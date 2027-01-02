//! Versioned, temporary BSP recovery record and a linked Win64 dry-run.
//! No control-register writes, stack switch, recovery jump, or CR3 activation.
pub const MAGIC:u64=0x31504d4152544c56; // "VLTRAMP1" in little endian
pub const RECORD_BYTES:u64=128;
pub const OBS_BYTES:u64=64;
pub const FRAME_BYTES:u64=40; // return address and Win64 home space
const FLAG_MASK:u64=(1<<8)|(1<<9)|(3<<12)|(1<<14)|(1<<17)|(1<<18);
const HEADROOM:u64=16384;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Error {Geometry,Root,Checksum,State,Stack,Overlap,Observation,Mapping,Changed}
#[derive(Clone,Copy,Debug)]
pub struct Context{
    pub controls:[u64;6], // CR0, raw CR3, CR4, EFER, RFLAGS, CS
    pub width:u8,pub target:u64,pub floor:u64,pub top:u64,
    pub start:u64,pub end:u64,pub blockers:u32,
}
impl Context{
    fn validate(self)->Result<(),Error>{
        if self.floor==0||self.floor%4096!=0||self.top.checked_sub(self.floor)!=Some(63*4096)||
            self.start==0||!matches!(self.end.checked_sub(self.start),Some(1..=256))||
            self.end>1<<56||self.top>1<<56{return Err(Error::Geometry);}
        if !(32..=52).contains(&self.width){return Err(Error::Root);}
        let mask=((1u64<<self.width)-1)&!4095;
        let old=self.controls[1];let allowed=if self.controls[2]&(1<<17)!=0{4095}else{24};
        if old&mask==0||old&!(mask|allowed)!=0||self.target==0||self.target&!mask!=0||
            self.target==old&mask{return Err(Error::Root);}
        if self.controls[5]!=8||self.controls[4]&2==0||self.blockers&!255!=0{return Err(Error::State);}
        Ok(())
    }
}
pub fn hash(bytes:impl IntoIterator<Item=u8>)->u64{
    bytes.into_iter().fold(0xcbf29ce484222325,|h,v|(h^u64::from(v)).wrapping_mul(0x100000001b3))
}
#[repr(C,align(16))]
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Record{pub words:[u64;16]}
impl Record{
    pub fn new(c:Context)->Result<Self,Error>{
        c.validate()?;
        let [cr0,cr3,cr4,efer,flags,cs]=c.controls;
        let mut r=Self{words:[MAGIC,1,RECORD_BYTES,cr0,cr3,cr4,efer,flags&FLAG_MASK,cs,c.target,c.floor,c.top,c.start,c.end,u64::from(c.blockers),0]};
        r.words[15]=r.checksum();Ok(r)
    }
    fn checksum(&self)->u64{hash(self.words[..15].iter().flat_map(|w|w.to_le_bytes()))}
    pub fn validate(&self,c:Context)->Result<(),Error>{
        if self.words[15]!=self.checksum(){return Err(Error::Checksum);}
        if *self!=Self::new(c)?{return Err(Error::State);}
        Ok(())
    }
}
#[repr(C,align(16))]
#[derive(Clone,Copy,Debug,Default)]
pub struct Observation{pub words:[u64;8]}
fn span(c:Context,a:u64,size:u64,alignment:u64)->Result<(u64,u64),Error>{
    let end=a.checked_add(size).ok_or(Error::Stack)?;
    if a%alignment!=0||a<c.floor||a-c.floor<HEADROOM||end>c.top{return Err(Error::Stack);}
    Ok((a,end))
}
fn disjoint(a:(u64,u64),b:(u64,u64))->Result<(),Error>{
    if a.0<b.1&&b.0<a.1{Err(Error::Overlap)}else{Ok(())}
}
pub fn buffers(c:Context,record:u64,obs:u64)->Result<(),Error>{
    c.validate()?;
    disjoint(span(c,record,RECORD_BYTES,16)?,span(c,obs,OBS_BYTES,16)?)
}
impl Observation{
    pub fn validate(&self,c:Context,r:&Record,record:u64,obs:u64,result:u64)->Result<(),Error>{
        r.validate(c)?;buffers(c,record,obs)?;
        let [cr0,cr3,cr4,rsp,ret,ptr,magic,sum]=self.words;
        if result!=1||[cr0,cr3,cr4]!=c.controls[..3]||ptr!=record||magic!=MAGIC||sum!=r.words[15]||
            ret==0||ret>=1<<56{return Err(Error::Observation);}
        if rsp%16!=8{return Err(Error::Stack);}
        let frame=span(c,rsp,FRAME_BYTES,8)?;
        disjoint(frame,span(c,record,RECORD_BYTES,16)?)?;
        disjoint(frame,span(c,obs,OBS_BYTES,16)?)?;
        Ok(())
    }
}
const _: [();128]=[();core::mem::size_of::<Record>()];
const _: [();64]=[();core::mem::size_of::<Observation>()];

// Leaf Win64 assembly. RCX points to read-only Record, RDX to a separate
// audited output buffer. Only volatile registers, no calls, no stack writes.
// The return address is sampled at the actual entry, not estimated by Rust.
#[cfg(target_os="uefi")]
core::arch::global_asm!(
    ".text",
    ".globl velix_trampoline_dry",
    ".globl velix_trampoline_end",
    "velix_trampoline_dry:",
    "mov rax, cr0",
    "mov [rdx], rax",
    "mov r8, cr3",
    "mov [rdx + 8], r8",
    "mov rax, cr4",
    "mov [rdx + 16], rax",
    "mov [rdx + 24], rsp",
    "mov rax, [rsp]",
    "mov [rdx + 32], rax",
    "mov [rdx + 40], rcx",
    "mov rax, [rcx]",
    "mov [rdx + 48], rax",
    "mov rax, [rcx + 120]",
    "mov [rdx + 56], rax",
    "xor eax, eax",
    "cmp r8, [rcx + 32]",
    "sete al",
    "ret",
    "velix_trampoline_end:",
);
#[cfg(target_os="uefi")]
extern "win64"{
    fn velix_trampoline_dry(record:*const Record,obs:*mut Observation)->u64;
    fn velix_trampoline_end();
}
#[cfg(target_os="uefi")]
pub fn code()->(u64,u64){
    (velix_trampoline_dry as *const () as u64,velix_trampoline_end as *const () as u64)
}
#[cfg(target_os="uefi")]
#[inline(always)]
pub unsafe fn probe(r:&Record,o:&mut Observation)->u64{velix_trampoline_dry(r,o)}

#[cfg(test)]
mod tests{
    use super::*;
    fn ctx()->Context{Context{controls:[0x80010001,0x1000,0x20,0xd00,2,8],width:40,target:0x2000,floor:0x201000,top:0x240000,start:0x100000,end:0x100040,blockers:0}}
    fn observed(c:Context,r:&Record)->Observation{Observation{words:[c.controls[0],c.controls[1],c.controls[2],0x230008,0x100080,0x231000,MAGIC,r.words[15]]}}
    #[test]fn layout_and_checksum(){let c=ctx();let r=Record::new(c).unwrap();assert_eq!(r.words[..3],[MAGIC,1,128]);assert_eq!(r.words[4],0x1000);assert_eq!(r.words[9],0x2000);assert_eq!(r.validate(c),Ok(()));assert_eq!(hash(b"hello".iter().copied()),0xa430d84680aabd0b);}
    #[test]fn every_word_corruption(){let c=ctx();for i in 0..16{let mut r=Record::new(c).unwrap();r.words[i]^=1;assert_eq!(r.validate(c),Err(Error::Checksum));}}
    #[test]fn resealed_wrong_state(){let c=ctx();let mut r=Record::new(c).unwrap();r.words[9]=0x3000;r.words[15]=r.checksum();assert_eq!(r.validate(c),Err(Error::State));}
    #[test]fn bad_roots(){for target in [0,0x1000,0x2001,1<<40]{let mut c=ctx();c.target=target;assert_eq!(Record::new(c),Err(Error::Root));}}
    #[test]fn pcid_raw_record(){let mut c=ctx();c.controls[1]=0x1abc;c.controls[2]|=1<<17;c.blockers=8;assert_eq!(Record::new(c).unwrap().words[4],0x1abc);}
    #[test]fn invalid_extent(){let mut c=ctx();c.end=c.start+257;assert_eq!(Record::new(c),Err(Error::Geometry));}
    #[test]fn good_observation(){let c=ctx();let r=Record::new(c).unwrap();assert_eq!(observed(c,&r).validate(c,&r,0x231000,0x232000,1),Ok(()));}
    #[test]fn reject_buffers(){let c=ctx();assert_eq!(buffers(c,c.floor,0x232000),Err(Error::Stack));assert_eq!(buffers(c,0x231000,0x231040),Err(Error::Overlap));assert_eq!(buffers(c,0x231008,0x232000),Err(Error::Stack));assert_eq!(buffers(c,0x231000,c.top-32),Err(Error::Stack));}
    #[test]fn reject_sample(){let c=ctx();let r=Record::new(c).unwrap();for i in [0,1,2,4,5,6,7]{let mut o=observed(c,&r);o.words[i]=0;assert_eq!(o.validate(c,&r,0x231000,0x232000,1),Err(Error::Observation));}assert_eq!(observed(c,&r).validate(c,&r,0x231000,0x232000,0),Err(Error::Observation));}
    #[test]fn reject_call_frame(){let c=ctx();let r=Record::new(c).unwrap();let mut o=observed(c,&r);o.words[3]=0x231008;assert_eq!(o.validate(c,&r,0x231000,0x232000,1),Err(Error::Overlap));o.words[3]=c.top-24;assert_eq!(o.validate(c,&r,0x231000,0x232000,1),Err(Error::Stack));o.words[3]=0x230000;assert_eq!(o.validate(c,&r,0x231000,0x232000,1),Err(Error::Stack));}
}
