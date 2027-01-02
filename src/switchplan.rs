//! Versioned, non-authorizing recovery preflight and reversible CR3 model.
//! All actions are data; this module has no hardware instructions.
pub const WORDS:usize=50;
pub const BYTES:u64=WORDS as u64*8;
pub const CHECKSUM:usize=WORDS-1;
pub const MAGIC:u64=u64::from_le_bytes(*b"VLXSWP01");
pub const DEFERRED:u64=0x700;
pub const LIVE_CPU:u64=0x1000;
pub const TEST_VIEW:u64=0x2000;
const PGE:u64=128;
const PCIDE:u64=1<<17;
const OFFSET:u64=4095;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Error {Geometry,Fields,Sample,Checksum,Layout,Policy,Stale,Sequence,Changed}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct State{pub root:u64,pub cr4:u64}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Action{pub op:u64,pub value:u64}
impl Action{
    pub fn label(self)->&'static str{match self.op{1=>"clear-pge",2=>"load-cr3",3=>"restore-pge",_=>"invalid"}}
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Sequence{steps:[Action;3],len:usize}
impl Sequence{
    fn new()->Self{Self{steps:[Action{op:0,value:0};3],len:0}}
    fn push(&mut self,op:u64,value:u64)->Result<(),Error>{
        if self.len>=3{return Err(Error::Sequence);}
        self.steps[self.len]=Action{op,value};self.len+=1;Ok(())
    }
    pub fn actions(&self)->&[Action]{&self.steps[..self.len]}
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Model{pub initial:State,pub target:u64,pub allowed:bool,forward:Sequence}
impl Model{
    pub fn new(initial:State,target:u64,allowed:bool)->Result<Self,Error>{
        let mut m=Self{initial,target,allowed,forward:Sequence::new()};
        if allowed{
            if initial.root==0||initial.root&OFFSET!=0||target==0||target&OFFSET!=0||
                initial.root==target||initial.cr4&PCIDE!=0{return Err(Error::Fields);}
            if initial.cr4&PGE!=0{m.forward.push(1,initial.cr4&!PGE)?;}
            m.forward.push(2,target)?;
            if initial.cr4&PGE!=0{m.forward.push(3,initial.cr4)?;}
        }
        Ok(m)
    }
    pub fn forward(&self)->&[Action]{self.forward.actions()}
    // This is a deliberately constrained model, not an instruction executor.
    // CR3 may change only with PGE/PCIDE clear and between the exact roots.
    pub fn apply(self,state:State,a:Action)->Result<State,Error>{
        if !self.allowed||(state.root!=self.initial.root&&state.root!=self.target)||
            state.cr4&!PGE!=self.initial.cr4&!PGE||state.cr4&PCIDE!=0{return Err(Error::Sequence);}
        let mut next=state;
        match a.op{
            1 if self.initial.cr4&PGE!=0&&state.cr4==self.initial.cr4&&a.value==state.cr4&!PGE=>next.cr4=a.value,
            2 if state.cr4&PGE==0&&a.value!=state.root&&(a.value==self.initial.root||a.value==self.target)=>next.root=a.value,
            3 if self.initial.cr4&PGE!=0&&state.cr4==self.initial.cr4&!PGE&&a.value==self.initial.cr4=>next.cr4=a.value,
            _=>return Err(Error::Sequence),
        }
        Ok(next)
    }
    pub fn prefix(self,n:usize)->Result<State,Error>{
        if n>self.forward().len(){return Err(Error::Sequence);}
        let mut s=self.initial;
        for &a in &self.forward()[..n]{s=self.apply(s,a)?;}
        Ok(s)
    }
    pub fn rollback(self,n:usize)->Result<Sequence,Error>{
        let mut s=self.prefix(n)?;
        let mut seq=Sequence::new();
        if s.root!=self.initial.root{
            if s.cr4&PGE!=0{seq.push(1,self.initial.cr4&!PGE)?;s=self.apply(s,*seq.actions().last().unwrap())?;}
            seq.push(2,self.initial.root)?;s=self.apply(s,*seq.actions().last().unwrap())?;
        }
        if s.cr4!=self.initial.cr4{seq.push(3,self.initial.cr4)?;s=self.apply(s,*seq.actions().last().unwrap())?;}
        if s!=self.initial{return Err(Error::Sequence);}
        Ok(seq)
    }
    pub fn digest(self)->Result<u64,Error>{
        let len=self.forward().len();
        let mut h=Hasher::new();
        h.add(&[len as u64,self.initial.root,self.initial.cr4,self.target]);
        let mut state=self.initial;
        for (i,&a) in self.forward().iter().enumerate(){
            state=self.apply(state,a)?;
            h.add(&[1,i as u64,a.op,a.value,state.root,state.cr4]);
        }
        if len>0&&state!= (State{root:self.target,cr4:self.initial.cr4}){return Err(Error::Sequence);}
        for n in 0..=len{
            let mut s=self.prefix(n)?;
            let rev=self.rollback(n)?;
            h.add(&[2,n as u64,rev.actions().len() as u64,s.root,s.cr4]);
            for (i,&a) in rev.actions().iter().enumerate(){
                s=self.apply(s,a)?;
                h.add(&[3,n as u64,i as u64,a.op,a.value,s.root,s.cr4]);
            }
            if s!=self.initial{return Err(Error::Sequence);}
        }
        Ok(h.0)
    }
}
struct Hasher(u64);
impl Hasher{
    fn new()->Self{Self(0xcbf29ce484222325)}
    fn add(&mut self,words:&[u64]){
        for w in words{for b in w.to_le_bytes(){self.0=(self.0^u64::from(b)).wrapping_mul(0x100000001b3);}}
    }
}
pub fn checksum(words:&[u64])->u64{let mut h=Hasher::new();h.add(words);h.0}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Evidence{
    pub controls:[u64;6],pub target:u64,pub view_cr4:u64,pub live_cpu:u32,pub view_cpu:u32,
    pub activation_checksum:u64,pub activation_blockers:u64,pub recovery_checksum:u64,
    pub arena_digest:u64,pub inherited_digest:u64,pub pat:u64,pub mtrr_digest:u64,
    pub code:[u64;5], // start,end,leaf,return,linked code hash
    pub stack:[u64;4],pub slot:u64,pub obs:u64,pub sample:[u64;10],pub frame:[u64;5],
}
impl Evidence{
    pub fn blockers(self)->u64{self.activation_blockers|
        (if self.live_cpu!=0{LIVE_CPU}else{0})|
        (if self.view_cr4!=self.controls[2]{TEST_VIEW}else{0})}
    pub fn check(self)->Result<(),Error>{
        let meta=self.controls[5];
        let width=(meta>>16)&255;let depth=(meta>>24)&255;
        if !(32..=52).contains(&width)||!(4..=5).contains(&depth)||meta>>32!=0||
            meta&0xffff!=8||self.controls[1]==0||self.target==0||self.target&OFFSET!=0||
            self.target>>width!=0||self.target==self.controls[1]&!OFFSET||
            self.live_cpu&!255!=0||self.view_cpu&!255!=0||
            (self.view_cr4^self.controls[2])&!(PGE|PCIDE)!=0||
            self.activation_blockers&!0x73f!=0||self.activation_blockers&DEFERRED!=DEFERRED||
            (self.activation_blockers&1!=0)!=(self.view_cpu!=0){return Err(Error::Fields);}
        let [start,end,leaf,ret,_]=self.code;
        let [base,floor,top,entry]=self.stack;
        let slot_end=self.slot.checked_add(4096).ok_or(Error::Geometry)?;
        let obs_end=self.obs.checked_add(80).ok_or(Error::Geometry)?;
        if start==0||end>1<<56||!matches!(end.checked_sub(start),Some(1..=256))||
            !(start<ret&&ret<leaf&&leaf<end)||
            base==0||base&OFFSET!=0||top.checked_sub(base)!=Some(65536)||floor!=base+4096||
            top>1<<56||entry!=top-40||entry%16!=8||
            self.slot==0||self.slot&OFFSET!=0||slot_end>1<<56||self.slot<top&&base<slot_end||
            self.obs==0||self.obs%16!=0||obs_end>1<<56||self.obs<top&&base<obs_end||
            self.obs<slot_end&&self.slot<obs_end{return Err(Error::Geometry);}
        let [old,pre,actual_entry,actual_ret,sum,leaf_root,restored,post,shadow,flags]=self.sample;
        let old_end=old.checked_add(40).ok_or(Error::Geometry)?;
        if old==0||old%16!=8||old_end>1<<56||old<top&&base<old_end||
            old<obs_end&&self.obs<old_end||old<slot_end&&self.slot<old_end||
            old!=restored||[pre,leaf_root,post]!=[self.controls[1];3]||actual_entry!=entry||
            actual_ret!=ret||sum!=self.recovery_checksum||shadow!=sum||
            flags&0x67300!=self.controls[4]||flags&2==0||self.frame!=[ret,sum,0,0,0]{
            return Err(Error::Sample);
        }
        Ok(())
    }
    pub fn model(self)->Result<Model,Error>{
        self.check()?;
        // Simulate only if every non-deferred activation prerequisite and
        // actual CPU plan is clean. A synthetic CR4 view is expressly
        // hypothetical; it is retained as a blocker to hardware activation.
        let allowed=self.activation_blockers&!DEFERRED==0&&self.live_cpu==0;
        Model::new(State{root:self.controls[1],cr4:self.view_cr4},self.target,allowed)
    }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Record{pub words:[u64;WORDS]}
impl Record{
    pub fn new(e:Evidence)->Result<Self,Error>{
        let m=e.model()?;
        let mut w=[0;WORDS];
        w[..3].copy_from_slice(&[MAGIC,1,BYTES]);
        w[3..9].copy_from_slice(&e.controls);
        w[9..20].copy_from_slice(&[e.target,e.view_cr4,u64::from(e.live_cpu),u64::from(e.view_cpu),
            e.activation_checksum,e.activation_blockers,e.recovery_checksum,e.arena_digest,e.inherited_digest,e.pat,e.mtrr_digest]);
        w[20..25].copy_from_slice(&e.code);w[25..29].copy_from_slice(&e.stack);
        w[29..31].copy_from_slice(&[e.slot,e.obs]);w[31..41].copy_from_slice(&e.sample);
        w[41..46].copy_from_slice(&e.frame);
        w[46..49].copy_from_slice(&[e.blockers(),m.forward().len() as u64,m.digest()?]);
        w[CHECKSUM]=checksum(&w[..CHECKSUM]);
        Ok(Self{words:w})
    }
    pub fn validate(&self,e:Evidence)->Result<u64,Error>{
        if self.words[..3]!=[MAGIC,1,BYTES]{return Err(Error::Layout);}
        if self.words[CHECKSUM]!=checksum(&self.words[..CHECKSUM]){return Err(Error::Checksum);}
        let expected=Self::new(e)?;
        if self.words[46..49]!=expected.words[46..49]||self.words[46]&DEFERRED!=DEFERRED{return Err(Error::Policy);}
        if *self!=expected{return Err(Error::Stale);}
        Ok(self.words[46])
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    fn e()->Evidence{Evidence{controls:[0x80010001,0x1000,0x20,0xd00,0,8|(40<<16)|(4<<24)],
        target:0x2000,view_cr4:0x20,live_cpu:0,view_cpu:0,activation_checksum:10,activation_blockers:DEFERRED,
        recovery_checksum:11,arena_digest:12,inherited_digest:13,pat:14,mtrr_digest:15,
        code:[0x500000,0x500083,0x500056,0x50003f,16],stack:[0x300000,0x301000,0x310000,0x30ffd8],
        slot:0x100000,obs:0x230100,sample:[0x230008,0x1000,0x30ffd8,0x50003f,11,0x1000,0x230008,0x1000,11,2],
        frame:[0x50003f,11,0,0,0]}}
    #[test]fn ordinary_and_pge_rollback_every_prefix(){
        for cr4 in [0x20,0xa0]{
            let m=Model::new(State{root:0x1000,cr4},0x2000,true).unwrap();
            assert_eq!(m.forward().len(),if cr4&PGE!=0{3}else{1});
            assert_eq!(m.prefix(m.forward().len()).unwrap(),State{root:0x2000,cr4});
            for n in 0..=m.forward().len(){let mut s=m.prefix(n).unwrap();for &a in m.rollback(n).unwrap().actions(){s=m.apply(s,a).unwrap();}assert_eq!(s,m.initial);}
            assert!(m.digest().is_ok());
        }
    }
    #[test]fn pge_partial_rollback(){let m=Model::new(State{root:0x1000,cr4:0xa0},0x2000,true).unwrap();
        assert_eq!(m.rollback(1).unwrap().actions(),&[Action{op:3,value:0xa0}]);
        assert_eq!(m.rollback(2).unwrap().actions(),&[Action{op:2,value:0x1000},Action{op:3,value:0xa0}]);assert_eq!(m.rollback(3).unwrap().actions().len(),3);}
    #[test]fn reject_illegal_actions(){let m=Model::new(State{root:0x1000,cr4:0xa0},0x2000,true).unwrap();
        assert_eq!(m.apply(m.initial,Action{op:2,value:0x2000}),Err(Error::Sequence));
        assert_eq!(m.apply(m.prefix(1).unwrap(),Action{op:2,value:0x3000}),Err(Error::Sequence));
        assert_eq!(m.rollback(4),Err(Error::Sequence));assert_eq!(Model::new(State{root:0x1000,cr4:PCIDE},0x2000,true),Err(Error::Fields));}
    #[test]fn blocked_and_synthetic_view(){let mut x=e();x.activation_blockers|=2;
        assert!(x.model().unwrap().forward().is_empty());assert_eq!(x.model().unwrap().rollback(0).unwrap().actions().len(),0);
        x=e();x.view_cr4|=PGE;assert_eq!(x.blockers(),DEFERRED|TEST_VIEW);assert_eq!(x.model().unwrap().forward().len(),3);
        x=e();x.live_cpu=8;assert_eq!(x.blockers(),DEFERRED|LIVE_CPU);assert!(x.model().unwrap().forward().is_empty());}
    #[test]fn versioned_record_and_corruption(){let x=e();let r=Record::new(x).unwrap();assert_eq!(r.validate(x),Ok(DEFERRED));assert_eq!(BYTES,400);
        for i in 3..WORDS{let mut p=r;p.words[i]^=1;assert_eq!(p.validate(x),Err(Error::Checksum));}}
    #[test]fn resealed_stale_and_forged_policy(){let x=e();let mut r=Record::new(x).unwrap();r.words[24]^=1;r.words[CHECKSUM]=checksum(&r.words[..CHECKSUM]);assert_eq!(r.validate(x),Err(Error::Stale));
        let mut r=Record::new(x).unwrap();r.words[46]=0;r.words[CHECKSUM]=checksum(&r.words[..CHECKSUM]);assert_eq!(r.validate(x),Err(Error::Policy));}
    #[test]fn validates_observed_receipts(){let mut x=e();x.sample[5]^=4096;assert_eq!(x.model(),Err(Error::Sample));x=e();x.frame[4]=1;assert_eq!(x.model(),Err(Error::Sample));
        x=e();x.stack[3]-=8;assert_eq!(x.model(),Err(Error::Geometry));}
}
