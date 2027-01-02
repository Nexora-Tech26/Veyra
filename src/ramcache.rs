//! Conservative WB preflight for the RAM backing the detached image and
//! its complete arena (including unused frames). This is a gate report,
//! not permission to load CR3. No cache-control or paging register writes.
const PAGE:u64=4096;
const WB:u8=6;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Error{Range,Missing(u64),Identity(u64),Selector(u64),Target(u64),Counts,ActiveRootChanged}
#[derive(Clone,Copy,Debug)]
pub struct Page{
    pub physical:u64,pub inherited_selector:u8,pub inherited_type:Option<u8>,
    pub planned_present:bool,pub actual_present:bool,pub actual_selector:u8,
    pub target_type:Option<u8>,pub mtrr_type:Option<u8>,
}
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub struct Stats{
    pub pages:u64,pub present:u64,pub absent:u64,pub inherited_wb:u64,
    pub inherited_other:u64,pub inherited_unknown:u64,pub selector_conflicts:u64,
    pub target_wb:u64,pub target_other:u64,pub target_unknown:u64,
    pub arena_pages:u64,pub arena_wb:u64,pub walk_wb:u64,
}
impl Stats{
    pub fn blocked(self)->bool{
        self.inherited_wb!=self.pages||self.selector_conflicts!=0||self.target_wb!=self.present||
            self.arena_wb!=self.arena_pages||self.walk_wb!=self.arena_pages
    }
}
pub fn inspect(start:u64,end:u64,arena_start:u64,arena_end:u64,walk_controls_ok:bool,
    mut lookup:impl FnMut(u64)->Option<Page>)->Result<Stats,Error>{
    if start==0||start>=end||start%PAGE!=0||end%PAGE!=0||arena_start<start||arena_end>end||
        arena_start>=arena_end||arena_start%PAGE!=0||arena_end%PAGE!=0||end-start>16384*PAGE{
        return Err(Error::Range);
    }
    let mut s=Stats::default();
    for va in (start..end).step_by(PAGE as usize){
        let p=lookup(va).ok_or(Error::Missing(va))?;
        if p.physical!=va{return Err(Error::Identity(va));}
        if p.inherited_selector>=8{return Err(Error::Selector(va));}
        if p.planned_present!=p.actual_present||(p.actual_present&&p.actual_selector!=0){
            return Err(Error::Target(va));
        }
        s.pages+=1;
        s.selector_conflicts+=(p.inherited_selector!=0) as u64;
        match p.inherited_type{Some(WB)=>s.inherited_wb+=1,Some(_)=>s.inherited_other+=1,None=>s.inherited_unknown+=1}
        if p.actual_present{
            s.present+=1;
            match p.target_type{Some(WB)=>s.target_wb+=1,Some(_)=>s.target_other+=1,None=>s.target_unknown+=1}
        }else{s.absent+=1;}
        if arena_start<=va&&va<arena_end{
            if !p.actual_present{return Err(Error::Target(va));}
            s.arena_pages+=1;
            // PWT/PCD are both zero in the strict detached link codec and
            // candidate root. Require actual WB MTRR for paging-structure
            // fetches; PAT leaf selection alone cannot prove this.
            if walk_controls_ok&&p.mtrr_type==Some(WB){s.walk_wb+=1;}
            if p.inherited_selector==0&&p.inherited_type==Some(WB)&&p.target_type==Some(WB){
                s.arena_wb+=1;
            }
        }
    }
    if s.pages!=s.present+s.absent||s.pages!=s.inherited_wb+s.inherited_other+s.inherited_unknown||
       s.present!=s.target_wb+s.target_other+s.target_unknown||s.arena_pages!=(arena_end-arena_start)/PAGE{
        return Err(Error::Counts);
    }
    Ok(s)
}
#[cfg(test)]
mod tests{
    use super::*;
    fn good(va:u64)->Page{Page{physical:va,inherited_selector:0,inherited_type:Some(WB),
        planned_present:true,actual_present:true,actual_selector:0,target_type:Some(WB),mtrr_type:Some(WB)}}
    #[test] fn checks_every_page_including_gap_and_unused_arena(){
        let mut next=0x1000;
        let s=inspect(0x1000,0x5000,0x3000,0x5000,true,|va|{
            assert_eq!(va,next);next+=PAGE;
            let mut p=good(va);
            if va==0x2000{p.planned_present=false;p.actual_present=false;p.target_type=None;}
            Some(p)
        }).unwrap();
        assert_eq!((next,s.pages,s.present,s.absent,s.arena_pages,s.arena_wb,s.walk_wb),(0x5000,4,3,1,2,2,2));
        assert!(!s.blocked());
    }
    #[test] fn detects_final_frame_non_wb_and_unknown_types(){
        let s=inspect(0x1000,0x5000,0x3000,0x5000,true,|va|{
            let mut p=good(va);
            if va==0x4000{p.inherited_type=Some(4);p.target_type=None;p.mtrr_type=None;p.inherited_selector=1;}
            Some(p)
        }).unwrap();
        assert_eq!((s.inherited_other,s.target_unknown,s.selector_conflicts,s.arena_wb,s.walk_wb),(1,1,1,1,1));
        assert!(s.blocked());
    }
    #[test] fn matching_leaf_wb_does_not_authorize_walk(){
        let s=inspect(0x1000,0x2000,0x1000,0x2000,false,|va|Some(good(va))).unwrap();
        assert_eq!((s.arena_wb,s.walk_wb),(1,0));assert!(s.blocked());
        let s=inspect(0x1000,0x2000,0x1000,0x2000,true,|va|{
            let mut p=good(va);p.mtrr_type=Some(0);Some(p)
        }).unwrap();
        assert_eq!(s.walk_wb,0);assert!(s.blocked());
    }
    #[test] fn rejects_missing_alias_gap_in_arena_and_wrong_cache_encoding(){
        let call=|p|inspect(0x1000,0x2000,0x1000,0x2000,true,|_|p);
        assert_eq!(call(None),Err(Error::Missing(0x1000)));
        assert_eq!(call(Some(good(0x2000))),Err(Error::Identity(0x1000)));
        let mut p=good(0x1000);p.actual_selector=1;
        assert_eq!(call(Some(p)),Err(Error::Target(0x1000)));
        p.actual_selector=0;p.actual_present=false;p.planned_present=false;
        assert_eq!(call(Some(p)),Err(Error::Target(0x1000)));
    }
    #[test] fn unknown_current_type_blocks_even_with_zero_selector(){
        let s=inspect(0x1000,0x2000,0x1000,0x2000,true,|va|{
            let mut p=good(va);p.inherited_type=None;Some(p)
        }).unwrap();
        assert_eq!(s.inherited_unknown,1);assert!(s.blocked());
    }
}
