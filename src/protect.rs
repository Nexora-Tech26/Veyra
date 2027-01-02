//! Page-granular protection plan for the loaded image.
//! Plans are pure metadata. No page tables or control registers are written.
const PAGE:u64=4096;
// PE inventory permits 16 sections: at most 16 section ranges, 17 gaps,
// and the header. Two guard overlays can each split one range into three. Adjacent ranges with equal target policy are merged.
const CAPACITY:usize=38;
const NX:u64=1<<63;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Policy { Unmapped, ReadOnly, ReadExecute, ReadWrite }
impl Policy {
    pub fn label(self)->&'static str {
        match self {Self::Unmapped=>"none",Self::ReadOnly=>"ro",Self::ReadExecute=>"rx",Self::ReadWrite=>"rw"}
    }
    // Intended 4 KiB leaf permission bits only, not a complete PTE.
    // No address, cache, accessed, dirty, global or PAT bits are chosen here.
    // User/supervisor is always supervisor (U/S=0).
    pub fn leaf_permissions(self)->u64 {
        match self {Self::Unmapped=>0,Self::ReadOnly=>1|NX,Self::ReadExecute=>1,Self::ReadWrite=>3|NX}
    }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Range {pub start:u64,pub end:u64,pub policy:Policy}
impl Range {
    const EMPTY:Self=Self{start:0,end:0,policy:Policy::Unmapped};
    pub fn pages(self)->u64 {(self.end-self.start)/PAGE}
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Error {
    Range, Capacity, MissingPolicy(u64), Coverage(u64), NotMerged(u64),
    PolicyMismatch(u64), Required(u64),
}
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub struct Summary {pub pages:u64,pub ro:u64,pub rx:u64,pub rw:u64,pub unmapped:u64}
#[derive(Clone,Copy,Debug)]
pub struct Plan {ranges:[Range;CAPACITY],count:usize}
fn valid_span(start:u64,end:u64)->bool {
    start!=0&&start<end&&start%PAGE==0&&end%PAGE==0
}
impl Plan {
    pub fn build(start:u64,end:u64,mut policy:impl FnMut(u64)->Option<Policy>)->Result<Self,Error> {
        if !valid_span(start,end){return Err(Error::Range);}
        let mut p=Self{ranges:[Range::EMPTY;CAPACITY],count:0};
        for va in (start..end).step_by(PAGE as usize) {
            let want=policy(va).ok_or(Error::MissingPolicy(va))?;
            if p.count!=0&&p.ranges[p.count-1].policy==want {
                p.ranges[p.count-1].end=va+PAGE;
            }else{
                if p.count==CAPACITY{return Err(Error::Capacity);}
                p.ranges[p.count]=Range{start:va,end:va+PAGE,policy:want};
                p.count+=1;
            }
        }
        Ok(p)
    }
    pub fn ranges(&self)->&[Range] {&self.ranges[..self.count]}
    // Independently replay the expected policy for every 4 KiB page.
    // Reject malformed coverage and redundant intervals before allocation.
    pub fn validate(&self,start:u64,end:u64,mut expected:impl FnMut(u64)->Option<Policy>)->Result<Summary,Error> {
        if !valid_span(start,end)||self.count==0||self.count>CAPACITY{return Err(Error::Range);}
        let mut next=start;
        let mut last=None;
        let mut stats=Summary::default();
        for r in self.ranges() {
            if r.start!=next||!valid_span(r.start,r.end)||r.end>end{return Err(Error::Coverage(next));}
            if last==Some(r.policy){return Err(Error::NotMerged(r.start));}
            for va in (r.start..r.end).step_by(PAGE as usize) {
                if expected(va).ok_or(Error::MissingPolicy(va))?!=r.policy{return Err(Error::PolicyMismatch(va));}
            }
            let pages=r.pages();
            stats.pages+=pages;
            match r.policy {
                Policy::Unmapped=>stats.unmapped+=pages,
                Policy::ReadOnly=>stats.ro+=pages,
                Policy::ReadExecute=>stats.rx+=pages,
                Policy::ReadWrite=>stats.rw+=pages,
            }
            next=r.end;last=Some(r.policy);
        }
        if next!=end{return Err(Error::Coverage(next));}
        Ok(stats)
    }
    // Exact byte containment for a live object or entry point. The caller
    // has already validated coverage; every spanned page must have the
    // requested target policy, not just the first byte's page.
    pub fn require(&self,start:u64,bytes:u64,want:Policy)->Result<(),Error> {
        let end=start.checked_add(bytes).filter(|&e|e>start).ok_or(Error::Range)?;
        let mut next=start;
        for r in self.ranges() {
            if r.end<=next{continue;}
            if r.start>next||r.policy!=want{return Err(Error::Required(next));}
            next=end.min(r.end);
            if next==end{return Ok(());}
        }
        Err(Error::Required(next))
    }
    #[cfg(feature="test-protection-hole")]
    pub fn inject_hole(&mut self) {
        self.ranges[0].start+=PAGE;
    }
    #[cfg(feature="test-protection-role")]
    pub fn inject_executable_data(&mut self)->Result<(),Error> {
        let r=self.ranges[..self.count].iter_mut().find(|r|r.policy==Policy::ReadWrite).ok_or(Error::Range)?;
        r.policy=Policy::ReadExecute;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn role(va:u64)->Option<Policy> {
        Some(match va {
            0x1000|0x4000|0x5000=>Policy::ReadOnly,
            0x2000|0x3000=>Policy::ReadExecute,
            0x6000|0x7000=>Policy::ReadWrite,
            0x8000=>Policy::Unmapped,
            _=>return None,
        })
    }
    fn sample()->Plan {Plan::build(0x1000,0x9000,role).unwrap()}
    #[test] fn merge_and_cover_every_page() {
        let p=sample();
        assert_eq!(p.ranges(),&[
            Range{start:0x1000,end:0x2000,policy:Policy::ReadOnly},
            Range{start:0x2000,end:0x4000,policy:Policy::ReadExecute},
            Range{start:0x4000,end:0x6000,policy:Policy::ReadOnly},
            Range{start:0x6000,end:0x8000,policy:Policy::ReadWrite},
            Range{start:0x8000,end:0x9000,policy:Policy::Unmapped},
        ]);
        assert_eq!(p.validate(0x1000,0x9000,role),Ok(Summary{pages:8,ro:3,rx:2,rw:2,unmapped:1}));
    }
    #[test] fn exact_live_object_requirements() {
        let p=sample();
        assert_eq!(p.require(0x6100,0x1f00,Policy::ReadWrite),Ok(()));
        assert_eq!(p.require(0x6100,0x1f01,Policy::ReadWrite),Err(Error::Required(0x8000)));
        assert_eq!(p.require(0x3fff,1,Policy::ReadExecute),Ok(()));
        assert_eq!(p.require(0x3fff,2,Policy::ReadExecute),Err(Error::Required(0x4000)));
        assert_eq!(p.require(0xfff,1,Policy::ReadOnly),Err(Error::Required(0xfff)));
        assert_eq!(p.require(u64::MAX,1,Policy::ReadOnly),Err(Error::Range));
        assert_eq!(p.require(0x1000,0,Policy::ReadOnly),Err(Error::Range));
    }
    #[test] fn rejects_holes_overlaps_redundant_and_wrong_role() {
        let mut p=sample();p.ranges[1].start+=PAGE;
        assert_eq!(p.validate(0x1000,0x9000,role),Err(Error::Coverage(0x2000)));
        let mut p=sample();p.ranges[1].start-=PAGE;
        assert_eq!(p.validate(0x1000,0x9000,role),Err(Error::Coverage(0x2000)));
        let mut p=sample();p.ranges[3].policy=Policy::ReadOnly;
        assert_eq!(p.validate(0x1000,0x9000,role),Err(Error::NotMerged(0x6000)));
        let mut p=sample();p.ranges[3].policy=Policy::ReadExecute;
        assert_eq!(p.validate(0x1000,0x9000,role),Err(Error::PolicyMismatch(0x6000)));
        let mut p=sample();p.count-=1;
        assert_eq!(p.validate(0x1000,0x9000,role),Err(Error::Coverage(0x8000)));
    }
    #[test] fn rejects_bad_input_and_capacity_boundary() {
        assert_eq!(Plan::build(0,0x2000,role).unwrap_err(),Error::Range);
        assert_eq!(Plan::build(0x1001,0x2000,role).unwrap_err(),Error::Range);
        assert_eq!(Plan::build(0x1000,0xa000,role).unwrap_err(),Error::MissingPolicy(0x9000));
        let alternating=|va|Some(if va/PAGE%2==0{Policy::ReadOnly}else{Policy::ReadExecute});
        let end=PAGE*(CAPACITY as u64+1);
        assert_eq!(Plan::build(PAGE,end,alternating).unwrap().ranges().len(),CAPACITY);
        assert_eq!(Plan::build(PAGE,end+PAGE,alternating).unwrap_err(),Error::Capacity);
        let last=u64::MAX&!(PAGE-1);
        assert_eq!(Plan::build(last-PAGE,last,|_|Some(Policy::ReadOnly)).unwrap().validate(last-PAGE,last,|_|Some(Policy::ReadOnly)).unwrap().pages,1);
    }
    #[test] fn target_leaf_permissions_are_supervisor_and_never_wx() {
        assert_eq!(Policy::Unmapped.leaf_permissions(),0);
        assert_eq!(Policy::ReadOnly.leaf_permissions(),0x8000_0000_0000_0001);
        assert_eq!(Policy::ReadExecute.leaf_permissions(),1);
        assert_eq!(Policy::ReadWrite.leaf_permissions(),0x8000_0000_0000_0003);
        for p in [Policy::ReadOnly,Policy::ReadExecute,Policy::ReadWrite] {
            let f=p.leaf_permissions();
            assert!(f&1!=0&&f&4==0&&(f&2==0||f&NX!=0));
        }
    }
}
