//! Dedicated low BSP stack guard in a *detached* page-table hierarchy.
//! The canary frame remains owned by the kernel, never becomes PMM-free.
//! This module validates raw words without the builder's allocation metadata.
const PAGE:u64=4096;
const STACK_BYTES:u64=256*1024;
const ARENA_BYTES:u64=64*PAGE;
const ADDR:u64=0x000f_ffff_ffff_f000;
const RW_NX:u64=0x8000_0000_0000_0003;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Error {Geometry,Ownership,Overlap(u64),Free(u64),Policy,Inherited,Root,Path(u64),GuardWord(u64),Usable(u64),Changed}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Guard{base:u64,top:u64}
impl Guard{
    pub fn new(base:u64,top:u64,image_start:u64,image_end:u64)->Result<Self,Error>{
        Self::with_size(base,top,image_start,image_end,STACK_BYTES)
    }
    pub fn recovery(base:u64,top:u64,image_start:u64,image_end:u64)->Result<Self,Error>{
        Self::with_size(base,top,image_start,image_end,64*1024)
    }
    fn with_size(base:u64,top:u64,image_start:u64,image_end:u64,bytes:u64)->Result<Self,Error>{
        if base==0||base%PAGE!=0||top.checked_sub(base)!=Some(bytes)||
            image_start==0||image_start%PAGE!=0||image_end%PAGE!=0||
            base<image_start||top>image_end{return Err(Error::Geometry);}
        Ok(Self{base,top})
    }
    pub fn base(self)->u64{self.base}
    pub fn end(self)->u64{self.base+PAGE}
    pub fn top(self)->u64{self.top}
    pub fn contains(self,va:u64)->bool{self.base<=va&&va<self.end()}
    pub fn usable_pages(self)->u64{(self.top-self.end())/PAGE}
    pub fn ownership(self,stack:(u64,u64),retained:bool,reserved:bool,
        others:impl IntoIterator<Item=(u64,u64)>,free:impl IntoIterator<Item=(u64,u64)>)->Result<(),Error>{
        if stack!=(self.base,self.top)||!retained||!reserved{return Err(Error::Ownership);}
        for (a,b) in others{
            if a>=b{return Err(Error::Ownership);}
            if a<self.top()&&self.base<b{return Err(Error::Overlap(a.max(self.base)));}
        }
        for (a,b) in free{
            if a>=b||a%PAGE!=0||b%PAGE!=0{return Err(Error::Ownership);}
            if a<self.top()&&self.base<b{return Err(Error::Free(a.max(self.base)));}
        }
        Ok(())
    }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Probe{pub level:u8,pub slot:u64,pub word:u64}
#[derive(Clone,Copy)]
pub struct Walk{pub root:u64,pub arena_start:u64,pub arena_end:u64,pub width:u8,pub depth:u8}
impl Walk{
    pub fn probe(self,va:u64,mut read:impl FnMut(usize,usize)->Option<u64>)->Result<Probe,Error>{
        let limit=match self.depth{4=>1u64<<47,5=>1u64<<56,_=>return Err(Error::Root)};
        if !(32..=52).contains(&self.width)||self.root==0||self.root!=self.arena_start||
            self.root%PAGE!=0||self.arena_end.checked_sub(self.arena_start)!=Some(ARENA_BYTES)||
            self.arena_end>1u64<<self.width{return Err(Error::Root);}
        if va==0||va%PAGE!=0||va>=limit{return Err(Error::Path(va));}
        let mask=((1u64<<self.width)-1)&ADDR;
        let mut frame=0usize;
        let mut seen=0u64;
        for level in (1..=self.depth).rev(){
            if frame>=64||seen&(1u64<<frame)!=0{return Err(Error::Path(va));}
            seen|=1u64<<frame;
            let index=((va>>(12+9*(level-1)))&511)as usize;
            let word=read(frame,index).ok_or(Error::Path(va))?;
            let slot=self.arena_start+frame as u64*PAGE+index as u64*8;
            if word==0||level==1{return Ok(Probe{level,slot,word});}
            let pa=word&mask;
            if word&!mask!=3||pa<self.arena_start||pa>=self.arena_end{return Err(Error::Path(va));}
            frame=((pa-self.arena_start)/PAGE)as usize;
        }
        Err(Error::Path(va))
    }
    pub fn verify(self,g:Guard,mut read:impl FnMut(usize,usize)->Option<u64>,
        mut report:impl FnMut(u64,Probe))->Result<u64,Error>{
        for va in (g.base()..g.top()).step_by(PAGE as usize){
            let p=self.probe(va,&mut read)?;
            report(va,p);
            if g.contains(va){
                if p.word!=0{return Err(Error::GuardWord(va));}
            }else if p.level!=1||p.word!=va|RW_NX{
                return Err(Error::Usable(va));
            }
        }
        Ok(g.usable_pages())
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    fn g()->Guard{Guard::new(0x200000,0x240000,0x100000,0x300000).unwrap()}
    fn walk()->Walk{Walk{root:0x100000,arena_start:0x100000,arena_end:0x140000,width:40,depth:4}}
    fn good(f:usize,i:usize)->Option<u64>{
        Some(match (f,i){(0,0)=>0x101003,(1,0)=>0x102003,(2,1)=>0x103003,(3,0)=>0,(3,1..=63)=>(0x200000+i as u64*PAGE)|RW_NX,_=>0})
    }
    #[test]fn exact_geometry(){assert_eq!(g().end(),0x201000);assert_eq!(g().usable_pages(),63);assert!(g().contains(0x200fff));assert!(!g().contains(0x201000));
        assert_eq!(Guard::new(0x200001,0x240001,0x100000,0x300000),Err(Error::Geometry));assert_eq!(Guard::new(0x200000,0x240000,0x201000,0x300000),Err(Error::Geometry));}
    #[test]fn physical_reservation(){let g=g();assert_eq!(g.ownership((g.base(),g.top()),true,true,[(0x1ff000,0x200000)],[(0x240000,0x241000)]),Ok(()));
        assert_eq!(g.ownership((g.base(),g.top()),true,false,[],[]),Err(Error::Ownership));
        assert_eq!(g.ownership((g.base(),g.top()),true,true,[(g.base()+1,g.end())],[]),Err(Error::Overlap(g.base()+1)));
        assert_eq!(g.ownership((g.base(),g.top()),true,true,[],[(g.base(),g.end())]),Err(Error::Free(g.base())));}
    #[test]fn recovery_geometry_and_whole_ownership(){
        let r=Guard::recovery(0x200000,0x210000,0x100000,0x300000).unwrap();
        assert_eq!(r.usable_pages(),15);
        assert_eq!(r.ownership((r.base(),r.top()),true,true,[],[(0x20f000,0x210000)]),Err(Error::Free(0x20f000)));
        assert_eq!(walk().verify(r,good,|_,_|{}),Ok(15));
    }
    #[test]fn raw_guard_and_all_usable_pages(){let mut n=0;assert_eq!(walk().verify(g(),good,|va,p|{if n==0{assert_eq!(p,Probe{level:1,slot:0x103000,word:0});}else{assert_eq!(p.word,va|RW_NX);}n+=1;}),Ok(63));assert_eq!(n,64);}
    #[test]fn rejects_guard_mapping_or_nonzero_absent(){for w in [0x200000|RW_NX,2]{assert_eq!(walk().verify(g(),|f,i|if(f,i)==(3,0){Some(w)}else{good(f,i)},|_,_|{}),Err(Error::GuardWord(0x200000)));}}
    #[test]fn rejects_first_or_last_usable_page(){for index in [1,63]{for w in [0,0x250000|RW_NX,0x200000+index as u64*PAGE|3]{assert_eq!(walk().verify(g(),|f,i|if(f,i)==(3,index){Some(w)}else{good(f,i)},|_,_|{}),Err(Error::Usable(0x200000+index as u64*PAGE)));}}}
    #[test]fn absent_branch_and_invalid_link(){assert_eq!(walk().probe(0x200000,|_,_|Some(0)).unwrap().level,4);
        for w in [0x101007,0x140003,0x100003,1u64<<40|3,0x101083]{assert_eq!(walk().probe(0x200000,|_,_|Some(w)),Err(Error::Path(0x200000)));}}
    #[test]fn five_level_walk(){let mut w=walk();w.depth=5;assert_eq!(w.probe(0x200000,|f,i|if f==0{Some(0x101003)}else{good(f-1,i).map(|v|if v&3==3&&f<=3{v+PAGE}else{v})}).unwrap(),Probe{level:1,slot:0x104000,word:0});}
}
