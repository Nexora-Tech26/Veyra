//! Read-only, path-aware alias audit of inherited AMD64 translations.
//! Unlike a unique-table census, each incoming link contributes a virtual
//! path. Only the previously validated physical table frames can be read.
//! No target memory is accessed, and no paging/cache register is written.
const MASK:u64=0x000f_ffff_ffff_f000;
const PAGE:u64=4096;
// Allow the full unique inventory plus a bounded amount of sharing;
// an exponentially shared tree must not stall early boot indefinitely.
pub const SLOT_BUDGET:u64=8*1024*1024;
const MATCH_BUDGET:u64=32768;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Error {
    Range, Root, Unverified{frame:u64,level:u8}, Unreadable(u64),
    Entry{addr:u64,level:u8}, Budget, Matches, Identity{expected:u64,actual:u64},
    ActiveRootChanged,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Overlap {
    pub va:u64,pub pa:u64,pub size:u64,pub start:u64,pub end:u64,pub selector:u8,
}
impl Overlap {
    pub fn pages(self)->u64{(self.end-self.start)/PAGE}
    pub fn identity(self)->bool{self.va==self.pa}
}
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub struct Stats {
    pub paths:u64,pub slots:u64,pub absent:u64,pub links:u64,
    pub leaf4k:u64,pub leaf2m:u64,pub leaf1g:u64,
    pub identity_leaves:u64,pub alias_leaves:u64,pub identity_pages:u64,pub alias_pages:u64,
    pub selector_conflict:u64,pub effective_conflict:u64,pub unresolved:u64,
}
impl Stats {
    // Even a same-selector alias is a transition blocker until a later
    // policy explicitly accounts for its lifetime and global-TLB state.
    pub fn blocked(self,candidate:Option<(u8,u8)>)->bool{
        candidate.is_none()||self.alias_pages!=0||self.selector_conflict!=0||
        self.effective_conflict!=0||self.unresolved!=0
    }
}
struct Walk<V,R,O> {
    start:u64,end:u64,width:u8,depth:u8,budget:u64,candidate:Option<(u8,u8)>,
    verified:V,read:R,observe:O,stats:Stats,
}
impl<V,R,O> Walk<V,R,O>
where V:FnMut(u64,u8)->bool,R:FnMut(u64,u64,u8)->Option<u64>,
      O:FnMut(Overlap)->Option<u8> {
    fn visit(&mut self,frame:u64,level:u8,prefix:u64)->Result<(),Error>{
        if frame==0||frame>=(1u64<<self.width)||!(self.verified)(frame,level){
            return Err(Error::Unverified{frame,level});
        }
        // Reserve a complete table's read budget before touching its slots.
        if self.stats.slots+512>self.budget{return Err(Error::Budget);}
        self.stats.paths+=1;
        for i in 0..512u64{
            // The budget must also account for recursive descent in the
            // middle of this loop, not merely at the start of the table.
            if self.stats.slots==self.budget{return Err(Error::Budget);}
            let shift=12+9*(level-1);
            let mut va=prefix|(i<<shift);
            if level==self.depth&&i>=256{va|=u64::MAX<<(shift+9);}
            let addr=frame+i*8;
            let word=(self.read)(addr,va,level).ok_or(Error::Unreadable(addr))?;
            self.stats.slots+=1;
            if word&1==0{self.stats.absent+=1;continue;}
            let bad=Error::Entry{addr,level};
            let physical=word&MASK;
            if physical>=(1u64<<self.width){return Err(bad);}
            if level>1&&word&128==0{
                self.stats.links+=1;
                self.visit(physical,level-1,va)?;
                continue;
            }
            if level>3{return Err(bad);}
            let size=1u64<<shift;
            if physical&(size-1)&!0x1000!=0{return Err(bad);}
            let pa=physical&!(size-1);
            let end=pa.checked_add(size).filter(|e|*e<=(1u64<<self.width)).ok_or(bad)?;
            match level{1=>self.stats.leaf4k+=1,2=>self.stats.leaf2m+=1,3=>self.stats.leaf1g+=1,_=>return Err(bad)}
            let lo=self.start.max(pa);
            let hi=self.end.min(end);
            if lo>=hi{continue;}
            if self.stats.identity_leaves+self.stats.alias_leaves==MATCH_BUDGET{return Err(Error::Matches);}
            let pat=if level==1{(word>>7)&1}else{(word>>12)&1};
            let row=Overlap{va,pa,size,start:lo,end:hi,selector:(((word>>3)&3)|(pat<<2)) as u8};
            let pages=row.pages();
            if row.identity(){self.stats.identity_leaves+=1;self.stats.identity_pages+=pages;}
            else{self.stats.alias_leaves+=1;self.stats.alias_pages+=pages;}
            let effective=(self.observe)(row);
            if effective.is_none(){self.stats.unresolved+=pages;}
            if let Some((selector,kind))=self.candidate{
                if row.selector!=selector{self.stats.selector_conflict+=pages;}
                if effective.is_some_and(|t|t!=kind){self.stats.effective_conflict+=pages;}
            }
        }
        Ok(())
    }
}
pub fn inspect(root:u64,depth:u8,width:u8,start:u64,end:u64,candidate:Option<(u8,u8)>,budget:u64,
    verified:impl FnMut(u64,u8)->bool,read:impl FnMut(u64,u64,u8)->Option<u64>,
    observe:impl FnMut(Overlap)->Option<u8>)->Result<Stats,Error>{
    if !matches!(depth,4|5)||!(32..=52).contains(&width)||start==0||start>=end||
        start%PAGE!=0||end%PAGE!=0||end>1u64<<width||
        end>1u64<<(if depth==4{47}else{56})||end-start>16384*PAGE||
        candidate.is_some_and(|(s,t)|s>=8||!matches!(t,0|1|6)){
        return Err(Error::Range);
    }
    if root==0||root%PAGE!=0||root>=1u64<<width{return Err(Error::Root);}
    let mut walk=Walk{start,end,width,depth,budget:budget.min(SLOT_BUDGET),candidate,verified,read,observe,stats:Stats::default()};
    walk.visit(root,depth,0)?;
    let expected=(end-start)/PAGE;
    if walk.stats.identity_pages!=expected{return Err(Error::Identity{expected,actual:walk.stats.identity_pages});}
    let s=walk.stats;
    if s.paths*512!=s.slots||s.links+1!=s.paths||s.absent+s.links+s.leaf4k+s.leaf2m+s.leaf1g!=s.slots{return Err(Error::Budget);}
    Ok(s)
}

#[cfg(test)]
mod tests{
    use super::*;
    fn level(a:u64,l:u8)->bool{matches!((a,l),(0x1000,4)|(0x2000,3)|(0x3000,2)|(0x4000,1))}
    fn entry(a:u64)->u64{match a{
        0x1000=>0x2001,0x2000=>0x3001,0x3008=>0x4001,0x4000=>0x200001,
        0x4008=>0x201001,_=>0
    }}
    #[test] fn exact_identity_and_shared_high_half_alias(){
        let clean=inspect(0x1000,4,40,0x200000,0x202000,Some((0,0)),SLOT_BUDGET,level,
            |a,_,_|Some(entry(a)),|_|Some(0)).unwrap();
        assert_eq!((clean.paths,clean.identity_pages,clean.alias_pages),(4,2,0));
        assert!(!clean.blocked(Some((0,0))));
        let mut rows=std::vec::Vec::new();
        let s=inspect(0x1000,4,40,0x200000,0x202000,Some((0,0)),SLOT_BUDGET,level,
            |a,va,_|Some(if a==0x1ff8{0x2001}else if a==0x4008&&va>>63!=0{entry(a)|8}else{entry(a)}),
            |r|{rows.push(r);Some(if r.selector==0{0}else{1})}).unwrap();
        assert_eq!((s.paths,s.identity_leaves,s.alias_leaves,s.identity_pages,s.alias_pages,s.selector_conflict,s.effective_conflict),(7,2,2,2,2,1,1));
        assert_eq!(rows[2].va,0xffff_ff80_0020_0000);
        assert!(s.blocked(Some((0,0))));
    }
    #[test] fn huge_and_small_alias_intersections_are_counted_not_expanded(){
        let s=inspect(0x1000,4,40,0x200000,0x202000,Some((4,0)),SLOT_BUDGET,level,
            |a,_,_|Some(match a{0x1000=>0x2001,0x2000=>0x3001,0x2008=>0x1081,
                0x3008=>0x201081,0x3010=>0x4001,0x4000=>0x200081,_=>0}),|_|Some(0)).unwrap();
        // One 2 MiB identity leaf, two alias leaves (1 GiB and 4 KiB).
        assert_eq!((s.identity_pages,s.alias_pages,s.leaf1g,s.leaf2m,s.leaf4k),(2,3,1,1,1));
        assert_eq!(s.selector_conflict,0);assert!(s.blocked(Some((4,0))));
    }
    #[test] fn la57_upper_canonical_last_address_no_overflow(){
        let check=|a,l|matches!((a,l),(0x1000,5)|(0x2000,4)|(0x3000,3)|(0x4000,2)|(0x5000,1));
        let mut last=0;
        let s=inspect(0x1000,5,40,0x1000,0x2000,Some((0,0)),SLOT_BUDGET,check,
            |a,_,_|Some(match a{0x1000|0x1ff8=>0x2001,0x2000|0x2ff8=>0x3001,0x3000|0x3ff8=>0x4001,
            0x4000|0x4ff8=>0x5001,0x5008|0x5ff8=>0x1001,_=>0}),
            |r|{last=r.va;None}).unwrap();
        assert_eq!(last,0xffff_ffff_ffff_f000);
        assert_eq!(s.identity_pages,1);
        assert!(s.alias_pages>0&&s.unresolved==s.identity_pages+s.alias_pages);
    }
    #[test] fn fails_closed_on_unverified_link_and_budget(){
        let e=inspect(0x1000,4,40,0x200000,0x202000,None,SLOT_BUDGET,level,
            |a,_,_|{assert_ne!(a,0x9000);Some(if a==0x1000{0x9001}else{0})},|_|None);
        assert_eq!(e,Err(Error::Unverified{frame:0x9000,level:3}));
        assert_eq!(inspect(0x1000,4,40,0x200000,0x202000,None,512,level,|a,_,_|Some(entry(a)),|_|None),Err(Error::Budget));
    }
    #[test] fn width_and_identity_coverage_must_be_valid(){
        let call=|word|inspect(0x1000,4,40,0x200000,0x202000,None,SLOT_BUDGET,level,
            |a,_,_|Some(if a==0x4008{word}else{entry(a)}),|_|None);
        assert_eq!(call(0),Err(Error::Identity{expected:2,actual:1}));
        assert_eq!(call((1<<40)|1),Err(Error::Entry{addr:0x4008,level:1}));
        assert_eq!(call(0x201001).unwrap().unresolved,2);
    }
}
