//! Read-only BSP transition preflight. Actions are data, never executed.
pub const MODE:u32=1;
pub const PROTECTION:u32=2;
pub const FLAGS:u32=4;
pub const PCID:u32=8;
pub const FEATURE:u32=16;
pub const ROOT:u32=32;
pub const CACHE:u32=64;
pub const GLOBAL:u32=128;
pub const CONTROL_FLAGS:u64=(1<<8)|(1<<9)|(3<<12)|(1<<14)|(1<<17)|(1<<18);
const PGE:u64=1<<7;
const PCIDE:u64=1<<17;
const ADDR:u64=0x000f_ffff_ffff_f000;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct State {pub cr0:u64,pub cr3:u64,pub cr4:u64,pub efer:u64,pub flags:u64,pub cs:u16}
impl State {
    pub fn same_controls(self,other:Self)->bool {
        self.cr0==other.cr0&&self.cr3==other.cr3&&self.cr4==other.cr4&&self.efer==other.efer&&
            self.cs==other.cs&&(self.flags^other.flags)&CONTROL_FLAGS==0
    }
}
#[derive(Clone,Copy)]
pub struct Caps {pub edx:u32,pub ecx:u32,pub ebx7:u32,pub ecx7:u32,pub ext_edx:u32,pub width:u8}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Action {ClearPge(u64),LoadCr3(u64),RestorePge(u64)}
impl Action {
    pub fn data(self)->(&'static str,u64) {match self{
        Self::ClearPge(v)=>("clear-pge",v),Self::LoadCr3(v)=>("load-cr3",v),Self::RestorePge(v)=>("restore-pge",v)}}
}
#[derive(Debug)]
pub struct Plan {pub blockers:u32,steps:[Action;3],len:usize}
impl Plan {pub fn actions(&self)->&[Action]{&self.steps[..self.len]}}
pub fn plan(c:Caps,s:State,depth:u8,target:u64,cache_blocked:bool,candidate_globals:u64)->Plan {
    let mut b=0;
    let five=s.cr4&(1<<12)!=0;
    let pcide=s.cr4&PCIDE!=0;
    let pge=s.cr4&PGE!=0;
    if s.cr0&0x80000001!=0x80000001||s.cr4&(1<<5)==0||
        s.efer&0x500!=0x500||c.edx&0x60!=0x60||c.ext_edx&(1<<29)==0||
        s.cs&3!=0||depth!=if five{5}else{4} {b|=MODE;}
    if s.cr0&(1<<16)==0||s.efer&(1<<11)==0||c.ext_edx&(1<<20)==0||
        s.cr4&((1<<22)|(1<<23)|(1<<24))!=0 {b|=PROTECTION;}
    if s.flags&CONTROL_FLAGS!=0||s.flags&2==0{b|=FLAGS;}
    if pcide {b|=PCID;}
    if (pge&&c.edx&(1<<13)==0)||(pcide&&c.ecx&(1<<17)==0)||(five&&c.ecx7&(1<<16)==0){b|=FEATURE;}
    if !(32..=52).contains(&c.width){b|=ROOT;}else{
        let mask=((1u64<<c.width)-1)&ADDR;
        let low=if pcide{0xfff}else{0x18};
        let old=s.cr3&mask;
        if old==0||s.cr3&!(mask|low)!=0||(!pcide&&s.cr3&0x18!=0)||
            target==0||target&!mask!=0||target==old {b|=ROOT;}
    }
    if cache_blocked||s.cr0&((1<<29)|(1<<30))!=0 {b|=CACHE;}
    if candidate_globals!=0 {b|=GLOBAL;}
    let mut p=Plan{blockers:b,steps:[Action::LoadCr3(target);3],len:0};
    if b==0 {
        if pge {p.steps=[Action::ClearPge(s.cr4&!PGE),Action::LoadCr3(target),Action::RestorePge(s.cr4)];p.len=3;}
        else{p.len=1;}
    }
    p
}

#[derive(Default,Debug,PartialEq,Eq)]
pub struct Stats {pub tables:u64,pub slots:u64,pub absent:u64,pub links:u64,pub leaf4k:u64,pub leaf2m:u64,pub leaf1g:u64,
    pub g4k:u64,pub g2m:u64,pub g1g:u64,pub ignored_link_g:u64}
impl Stats {pub fn global_pages(&self)->u64{self.g4k+512*self.g2m+262144*self.g1g}}
#[derive(Debug,PartialEq,Eq)]
pub enum Error {Format,Frame(u64),Read(u64),Entry(u64),Counts,Changed}
pub fn census(
    width:u8,depth:u8,frames:impl IntoIterator<Item=(u64,u8)>,
    mut known:impl FnMut(u64,u8)->bool,mut read:impl FnMut(u64,u8)->Option<u64>,
    mut report:impl FnMut(u64,u8,&Stats),
)->Result<Stats,Error>{
    if !(32..=52).contains(&width)||!(4..=5).contains(&depth){return Err(Error::Format);}
    let mask=((1u64<<width)-1)&ADDR;
    let mut all=Stats::default();
    let mut prev=0;
    for (base,level) in frames{
        if base<=prev||base&!mask!=0||level==0||level>depth||all.tables>=8192||!known(base,level){return Err(Error::Frame(base));}
        prev=base;
        let mut t=Stats{tables:1,slots:512,..Stats::default()};
        for i in 0..512{
            let addr=base+i*8;
            let w=read(addr,level).ok_or(Error::Read(addr))?;
            if w&1==0{t.absent+=1;continue;}
            if w&ADDR&!mask!=0{return Err(Error::Entry(addr));}
            let huge=w&128!=0&&level>1;
            let global=if w&256!=0{1}else{0};
            if huge&&level>3{return Err(Error::Entry(addr));}
            if level==1{t.leaf4k+=1;t.g4k+=global;}
            else if huge{
                let size=1u64<<(12+9*(level-1));
                if w&mask&(size-1)&!0x1000!=0{return Err(Error::Entry(addr));}
                if level==2{t.leaf2m+=1;t.g2m+=global;}else{t.leaf1g+=1;t.g1g+=global;}
            }else{
                if !known(w&mask,level-1){return Err(Error::Entry(addr));}
                t.links+=1;t.ignored_link_g+=global;
            }
        }
        report(base,level,&t);
        all.tables+=t.tables;all.slots+=t.slots;all.absent+=t.absent;all.links+=t.links;
        all.leaf4k+=t.leaf4k;all.leaf2m+=t.leaf2m;all.leaf1g+=t.leaf1g;
        all.g4k+=t.g4k;all.g2m+=t.g2m;all.g1g+=t.g1g;all.ignored_link_g+=t.ignored_link_g;
    }
    if all.tables==0{return Err(Error::Counts);}
    Ok(all)
}
#[cfg(test)]
mod tests{
    use super::*;
    fn caps()->Caps{Caps{edx:0x2060,ecx:1<<17,ebx7:1<<10,ecx7:1<<16,ext_edx:0x20100000,width:40}}
    fn state()->State{State{cr0:0x80010001,cr3:0x1000,cr4:0x20,efer:0xd00,flags:2,cs:8}}
    #[test]fn ordinary(){let p=plan(caps(),state(),4,0x2000,false,0);assert_eq!(p.blockers,0);assert_eq!(p.actions(),&[Action::LoadCr3(0x2000)]);}
    #[test]fn global_flush(){let mut s=state();s.cr4|=PGE;let p=plan(caps(),s,4,0x2000,false,0);assert_eq!(p.actions(),&[Action::ClearPge(0x20),Action::LoadCr3(0x2000),Action::RestorePge(0xa0)]);}
    #[test]fn pcid_deferred(){let mut s=state();s.cr4|=PCIDE;s.cr3|=123;let p=plan(caps(),s,4,0x2000,false,0);assert_eq!(p.blockers,PCID);assert!(p.actions().is_empty());}
    #[test]fn impossible_feature(){let mut s=state();s.cr4|=PGE;let mut c=caps();c.edx&=!(1<<13);assert_eq!(plan(c,s,4,0x2000,false,0).blockers,FEATURE);}
    #[test]fn roots(){for target in [0,0x1000,0x2001,1<<40,1<<63]{assert_eq!(plan(caps(),state(),4,target,false,0).blockers,ROOT);}let mut s=state();s.cr3|=8;assert_eq!(plan(caps(),s,4,0x2000,false,0).blockers,ROOT);}
    #[test]fn gates(){let mut s=state();s.cr0&=!(1<<16);s.flags|=1<<9;assert_eq!(plan(caps(),s,4,0x2000,true,1).blockers,PROTECTION|FLAGS|CACHE|GLOBAL);assert_eq!(plan(caps(),state(),5,0x2000,false,0).blockers,MODE);}
    #[test]fn controls(){let s=state();let mut t=s;t.flags^=0x41;assert!(s.same_controls(t));t.flags^=1<<9;assert!(!s.same_controls(t));}
    #[test]fn census_global_leaf_only(){
        let frames=[(0x1000,1),(0x2000,2),(0x3000,3),(0x4000,4)];
        let r=census(40,4,frames,|a,l|frames.contains(&(a,l)),|a,_|Some(match a{
            0x1000=>0x8101|128,0x2000=>0x1101,0x2008=>0x200181,0x3000=>0x2101,0x3008=>0x40000181,0x4000=>0x3101,_=>0
        }),|_,_,_|{}).unwrap();
        assert_eq!((r.tables,r.slots,r.links,r.g4k,r.g2m,r.g1g,r.ignored_link_g,r.global_pages()),(4,2048,3,1,1,1,3,262657));
    }
    #[test]fn rejects_bad_inventory(){assert!(census(40,4,[(0x1000,4),(0x1000,4)],|_,_|true,|_,_|Some(0),|_,_,_|{}).is_err());assert!(census(40,4,[(0x1000,4)],|a,_|a==0x1000,|_,_|Some(0x2001),|_,_,_|{}).is_err());}
}
