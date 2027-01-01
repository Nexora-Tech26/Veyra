//! Read-only architectural MTRR/PAT model for the boot CPU.
//! No MSR writes. Unsupported combinations remain unresolved; the model
//! is not a cache transition protocol or a platform-wide coherence proof.
pub const CAP:u32=0xfe;
pub const DEFAULT:u32=0x2ff;
pub const FIXED:[u32;11]=[0x250,0x258,0x259,0x268,0x269,0x26a,0x26b,0x26c,0x26d,0x26e,0x26f];
// The fixed-range MSR block begins at 0x250; do not read into it.
const MAX:usize=40;
const ENABLE:u64=1<<11;
const FIX_ENABLE:u64=1<<10;
const PAGE:u64=4096;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Error {
    Width, Count(usize), Missing(u32), Default(u64), FixedUnsupported, Type{msr:u32,value:u8},
    Base(usize), Mask(usize), Alignment(usize), Range,
}
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub struct Variable {pub start:u64,pub end:u64,pub kind:u8}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Uniform {Type(u8),Mixed,Undefined}
#[derive(Clone)]
pub struct Snapshot {
    pub cap:u64,pub default_raw:u64,pub enabled:bool,pub fixed_enabled:bool,
    pub variable_count:usize,pub valid_count:usize,pub default_type:u8,
    limit:u64,vars:[Variable;MAX],fixed:[u64;11],
}
fn kind(value:u8,wc:bool,msr:u32)->Result<u8,Error>{
    if matches!(value,0|4|5|6)||(value==1&&wc){Ok(value)}
    else{Err(Error::Type{msr,value})}
}
impl Snapshot {
    pub fn capture(width:u8,mut read:impl FnMut(u32)->Option<u64>)->Result<Self,Error>{
        if !(32..=52).contains(&width){return Err(Error::Width);}
        let mut read=|msr|read(msr).ok_or(Error::Missing(msr));
        let cap=read(CAP)?;
        let count=(cap&255) as usize;
        if count>MAX{return Err(Error::Count(count));}
        let raw=read(DEFAULT)?;
        let wc=cap&(1<<10)!=0;
        if raw&!0xcff!=0{return Err(Error::Default(raw));}
        let default_type=kind(raw as u8,wc,DEFAULT)?;
        let fixed_supported=cap&(1<<8)!=0;
        let fixed_enable=raw&FIX_ENABLE!=0;
        if fixed_enable&&!fixed_supported{return Err(Error::FixedUnsupported);}
        let limit=1u64<<width;
        let address=(limit-1)&!(PAGE-1);
        let mut s=Self{cap,default_raw:raw,enabled:raw&ENABLE!=0,
            fixed_enabled:fixed_enable,variable_count:count,valid_count:0,
            default_type,limit,vars:[Variable::default();MAX],fixed:[0;11]};
        // Read all supported fixed registers even if the global/fixed enable
        // is clear; only active fixed types are used in address resolution.
        if fixed_supported{
            for (i,&msr) in FIXED.iter().enumerate(){
                let v=read(msr)?;
                if fixed_enable&&s.enabled{
                    for b in v.to_le_bytes(){kind(b,wc,msr)?;}
                }
                s.fixed[i]=v;
            }
        }
        for i in 0..s.variable_count {
            let base_msr=0x200+2*i as u32;
            let base=read(base_msr)?;
            let mask=read(base_msr+1)?;
            // Invalid pairs have no mapping; their stale payload is ignored.
            if mask&ENABLE==0{continue;}
            if base&!(address|255)!=0{return Err(Error::Base(i));}
            if mask&!(address|ENABLE)!=0{return Err(Error::Mask(i));}
            let start=base&address;
            let length=((!mask)&address).checked_add(PAGE).ok_or(Error::Mask(i))?;
            if !length.is_power_of_two()||length>limit||
                mask&address!=address&!(length-1){return Err(Error::Mask(i));}
            if start&(length-1)!=0{return Err(Error::Alignment(i));}
            let end=start.checked_add(length).filter(|n|*n<=limit).ok_or(Error::Range)?;
            let kind=kind(base as u8,wc,base_msr)?;
            s.vars[s.valid_count]=Variable{start,end,kind};
            s.valid_count+=1;
        }
        Ok(s)
    }
    pub fn variables(&self)->&[Variable]{&self.vars[..self.valid_count]}
    pub fn at(&self,pa:u64)->Result<Option<u8>,Error>{
        if pa>=self.limit{return Err(Error::Range);}
        if !self.enabled{return Ok(Some(0));}
        if self.fixed_enabled&&pa<0x100000{
            let (i,j)=if pa<0x80000{(0,pa>>16)}
                else if pa<0xc0000{(1+((pa-0x80000)>>17) as usize,(pa>>14)&7)}
                else{(3+((pa-0xc0000)>>15) as usize,(pa>>12)&7)};
            return Ok(Some((self.fixed[i]>>(j*8)) as u8));
        }
        let mut types=0u8;
        for v in self.variables(){
            if v.start<=pa&&pa<v.end{types|=1<<v.kind;}
        }
        if types==0{return Ok(Some(self.default_type));}
        if types&1!=0{return Ok(Some(0));}
        if types.count_ones()==1{return Ok(Some(types.trailing_zeros() as u8));}
        if types==((1<<4)|(1<<6)){return Ok(Some(4));}
        Ok(None)
    }
    // Prove uniformity over the ENTIRE inherited leaf, not just visible
    // framebuffer subpages. Sweep every variable endpoint and fixed-page
    // boundary; no loop proportional to a 1 GiB leaf's page count.
    pub fn uniform(&self,start:u64,end:u64)->Result<Uniform,Error>{
        if start>=end||end>self.limit||start%PAGE!=0||end%PAGE!=0{return Err(Error::Range);}
        let Some(first)=self.at(start)? else{return Ok(Uniform::Undefined);};
        let mut mixed=false;
        if self.enabled{
            if self.fixed_enabled{
                let b=end.min(0x100000);
                let mut p=start+PAGE;
                while p<=b&&p<end{
                    match self.at(p)?{None=>return Ok(Uniform::Undefined),Some(t)=>mixed|=t!=first}
                    p+=PAGE;
                }
            }
            for v in self.variables(){
                for p in [v.start,v.end]{
                    if start<p&&p<end{
                        match self.at(p)?{None=>return Ok(Uniform::Undefined),Some(t)=>mixed|=t!=first}
                    }
                }
            }
        }
        Ok(if mixed{Uniform::Mixed}else{Uniform::Type(first)})
    }
}
impl Uniform {
    pub fn code(self)->u8{match self{Self::Type(t)=>t,Self::Mixed=>254,Self::Undefined=>255}}
}
// Conservative intersection of baseline Intel/AMD rules. In particular,
// don't infer a type for UC- or implementation-specific combinations.
// WB PAT delegates to MTRR; equal explicit types agree; a WB MTRR
// permits WT/WP/WC. UC over WB is deliberately left unresolved here
// (AMD distinguishes cache disable from MTRR UC). CD/NW must both be 0.
pub fn effective(mtrr:Uniform,pat:Option<u8>,cd:bool,nw:bool)->Option<u8>{
    if cd||nw{return None;}
    let Uniform::Type(m)=mtrr else{return None;};
    let p=pat?;
    if !matches!(m,0|1|4|5|6){return None;}
    if p==6||p==m||(m==6&&matches!(p,1|4|5)){Some(if p==6{m}else{p})}else{None}
}
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub struct Tally {pub counts:[u64;8],pub unresolved:u64,pub selectors:u8,pub leaves:u64}
impl Tally {
    pub fn observe(&mut self,selector:u8,pages:u64,ty:Option<u8>){
        self.leaves+=1;
        self.selectors|=1<<selector;
        if let Some(t)=ty{self.counts[t as usize]+=pages;}else{self.unresolved+=pages;}
    }
    // Only preserve one existing selector for a uniform UC or WC aperture.
    // This is a candidate, not an instruction to install it.
    pub fn candidate(&self)->Option<(u8,u8)>{
        if self.unresolved!=0||self.selectors.count_ones()!=1||self.leaves==0{return None;}
        for t in [0,1]{
            if self.counts[t]>0&&self.counts.iter().sum::<u64>()==self.counts[t]{
                return Some((self.selectors.trailing_zeros() as u8,t as u8))
            }
        }
        None
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    const W:u8=40;
    const A:u64=((1u64<<W)-1)&!4095;
    fn pair(start:u64,len:u64,t:u8)->(u64,u64){(start|t as u64,(A&!(len-1))|ENABLE)}
    fn make(cap:u64,def:u64,fix:[u64;11],pairs:&[(u64,u64)])->Result<Snapshot,Error>{
        Snapshot::capture(W,|i|match i{
            CAP=>Some(cap|pairs.len() as u64),DEFAULT=>Some(def),
            _=>if let Some(n)=FIXED.iter().position(|&x|x==i){Some(fix[n])}
               else{pairs.get(((i-0x200)/2) as usize).map(|p|if i&1==0{p.0}else{p.1})}
        })
    }
    #[test] fn default_disabled_and_no_ranges(){
        let s=make(0,6,[0;11],&[]).unwrap();assert_eq!(s.at(0x80000000),Ok(Some(0)));
        let s=make(0,ENABLE|6,[0;11],&[]).unwrap();assert_eq!(s.uniform(0,1<<W),Ok(Uniform::Type(6)));
        assert_eq!(s.at(1<<W),Err(Error::Range));
        assert_eq!(s.uniform(1,4096),Err(Error::Range));
    }
    #[test] fn fixed_blocks_and_priorities(){
        let mut fixed=[0x0606060606060606;11];fixed[0]=0x0606060606060400;
        fixed[1]=0x0606060606060605;fixed[2]=0x0606060606060600;
        fixed[3]=0x0606060606060604;fixed[10]=0x0006060606060606;
        let s=make(1<<8,ENABLE|FIX_ENABLE|6,fixed,&[pair(0,0x200000,0)]).unwrap();
        for (addr,t) in [(0,0),(0x10000,4),(0x80000,5),(0xa0000,0),(0xc0000,4),(0xff000,0),(0x100000,0)]{
            assert_eq!(s.at(addr),Ok(Some(t)));
        }
        assert_eq!(s.uniform(0,0x200000),Ok(Uniform::Mixed));
        let s=make(1<<8,ENABLE|6,fixed,&[pair(0,0x200000,0)]).unwrap();
        assert_eq!(s.uniform(0,0x200000),Ok(Uniform::Type(0)));
        assert!(matches!(make(0,ENABLE|FIX_ENABLE|6,[0;11],&[]),Err(Error::FixedUnsupported)));
    }
    #[test] fn variable_boundaries_and_precedence(){
        let a=pair(0x80000000,0x400000,6);let b=pair(0x80000000,0x200000,4);let c=pair(0x80100000,0x100000,0);
        let s=make(0,ENABLE|6,[0;11],&[a,b,c]).unwrap();
        assert_eq!(s.at(0x80000000),Ok(Some(4)));
        assert_eq!(s.at(0x80100000),Ok(Some(0)));
        assert_eq!(s.at(0x80200000),Ok(Some(6)));
        assert_eq!(s.uniform(0x80000000,0x80400000),Ok(Uniform::Mixed));
        let d=pair(0x80000000,0x200000,1);
        let s=make(1<<10,ENABLE|6,[0;11],&[d,b]).unwrap();
        assert_eq!(s.uniform(0x80000000,0x80200000),Ok(Uniform::Undefined));
        let s=make(1<<10,ENABLE|6,[0;11],&[d,b,pair(0x80000000,0x200000,0)]).unwrap();
        assert_eq!(s.uniform(0x80000000,0x80200000),Ok(Uniform::Type(0)));
    }
    #[test] fn entire_huge_leaf_checks_hidden_boundary(){
        let s=make(0,ENABLE|6,[0;11],&[pair(0x803ff000,4096,0)]).unwrap();
        assert_eq!(s.uniform(0x80200000,0x803e8000),Ok(Uniform::Type(6)));
        assert_eq!(s.uniform(0x80200000,0x80400000),Ok(Uniform::Mixed));
    }
    #[test] fn invalid_masks_types_and_alignment(){
        let (b,m)=pair(0x80000000,0x200000,0);
        assert!(matches!(make(0,ENABLE|6,[0;11],&[(b,m|512)]),Err(Error::Mask(0))));
        assert!(matches!(make(0,ENABLE|6,[0;11],&[(b,m&!(1<<30))]),Err(Error::Mask(0))));
        assert!(matches!(make(0,ENABLE|6,[0;11],&[(b+4096,m)]),Err(Error::Alignment(0))));
        assert!(matches!(make(0,ENABLE|6,[0;11],&[(b|(1<<W),m)]),Err(Error::Base(0))));
        assert!(matches!(make(0,ENABLE|6,[0;11],&[(b|1,m)]),Err(Error::Type{..})));
        assert!(matches!(make(0,ENABLE|2,[0;11],&[]),Err(Error::Type{..})));
        assert!(matches!(make(0,ENABLE|6|256,[0;11],&[]),Err(Error::Default(_))));
        assert_eq!(make(0,ENABLE|6,[0;11],&[(u64::MAX,0)]).unwrap().valid_count,0);
        assert!(matches!(Snapshot::capture(40,|_|None),Err(Error::Missing(CAP))));
        assert!(matches!(Snapshot::capture(40,|i|(i==CAP).then_some(41)),Err(Error::Count(41))));
    }
    #[test] fn effective_is_conservative(){
        for t in [0,1,4,5,6]{assert_eq!(effective(Uniform::Type(t),Some(6),false,false),Some(t));}
        assert_eq!(effective(Uniform::Type(6),Some(1),false,false),Some(1));
        assert_eq!(effective(Uniform::Type(0),Some(0),false,false),Some(0));
        for (m,p) in [(0,1),(4,5),(6,7),(6,0)]{
            assert_eq!(effective(Uniform::Type(m),Some(p),false,false),None);
        }
        assert_eq!(effective(Uniform::Mixed,Some(6),false,false),None);
        assert_eq!(effective(Uniform::Undefined,Some(6),false,false),None);
        assert_eq!(effective(Uniform::Type(0),None,false,false),None);
        assert_eq!(effective(Uniform::Type(0),Some(6),true,false),None);
    }
    #[test] fn candidate_requires_uniform_noncached_and_same_selector(){
        let mut t=Tally::default();assert_eq!(t.candidate(),None);
        t.observe(0,512,Some(0));t.observe(0,488,Some(0));assert_eq!(t.candidate(),Some((0,0)));
        let mut a=t;a.observe(1,1,Some(0));assert_eq!(a.candidate(),None);
        let mut b=t;b.observe(0,1,Some(1));assert_eq!(b.candidate(),None);
        let mut c=t;c.observe(0,1,None);assert_eq!(c.candidate(),None);
        let mut wb=Tally::default();wb.observe(0,1000,Some(6));assert_eq!(wb.candidate(),None);
    }
}
