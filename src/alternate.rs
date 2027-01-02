//! Bounded Win64 alternate-stack dry-run. No external calls on the
//! alternate stack, no control-register writes and no recovery jump.
pub const OBS_BYTES:u64=80;
pub const FLAGS_MASK:u64=0x67300;
#[repr(C,align(16))]
#[derive(Clone,Copy,Debug,Default)]
pub struct Observation{pub words:[u64;10]}
const _:()=assert!(core::mem::size_of::<Observation>()==OBS_BYTES as usize);
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Error {Geometry,Buffer,Controls,Result,Sample,Frame}
#[derive(Clone,Copy,Debug)]
pub struct Context{
    pub stack:[u64;4],pub bsp_floor:u64,pub bsp_top:u64,
    pub record:u64,pub obs:u64,pub cr3:u64,pub cr4:u64,pub flags:u64,pub checksum:u64,
    pub start:u64,pub end:u64,pub leaf:u64,pub returned:u64,
}
impl Context{
    pub fn check(self)->Result<(),Error>{
        let [base,floor,top,entry]=self.stack;
        if base==0||base%4096!=0||top.checked_sub(base)!=Some(65536)||floor!=base+4096||
            top>1<<56||entry!=top-40||entry%16!=8||
            self.bsp_floor<4096||self.bsp_floor%4096!=0||self.bsp_top.checked_sub(self.bsp_floor)!=Some(63*4096)||
            self.bsp_top>1<<56||base<self.bsp_top&&self.bsp_floor-4096<top||
            self.start==0||!matches!(self.end.checked_sub(self.start),Some(1..=256))||
            !(self.start<self.returned&&self.returned<self.leaf&&self.leaf<self.end){return Err(Error::Geometry);}
        let rend=self.record.checked_add(4096).ok_or(Error::Buffer)?;
        let oend=self.obs.checked_add(OBS_BYTES).ok_or(Error::Buffer)?;
        if self.record==0||self.record%4096!=0||rend>1<<56||
            self.record<top&&base<rend||self.record<self.bsp_top&&self.bsp_floor-4096<rend||
            self.obs%16!=0||self.obs<self.bsp_floor+16384||oend>self.bsp_top{return Err(Error::Buffer);}
        if self.cr3==0||self.cr4&(1<<23)!=0||self.flags&FLAGS_MASK!=0||self.flags&2==0{return Err(Error::Controls);}
        Ok(())
    }
    pub fn validate(self,o:Observation,result:u64)->Result<(),Error>{
        self.check()?;
        if result!=1{return Err(Error::Result);}
        let [old,pre,entry,ret,sum,leaf_cr3,restored,post,shadow,flags]=o.words;
        if [pre,leaf_cr3,post]!=[self.cr3;3]||entry!=self.stack[3]||ret!=self.returned||
            sum!=self.checksum||shadow!=self.checksum||old!=restored||flags&FLAGS_MASK!=0||flags&2==0{return Err(Error::Sample);}
        let frame_end=old.checked_add(40).ok_or(Error::Frame)?;
        if old%16!=8||old<self.bsp_floor+16384||frame_end>self.bsp_top||
            old<self.obs+OBS_BYTES&&self.obs<frame_end{return Err(Error::Frame);}
        Ok(())
    }
}

// R10 preserves the original RSP across the explicitly known internal
// leaf; only volatile registers are used. RCX=verified recovery page,
// RDX=separate BSP observation, R8=exact audited recovery stack top.
// The wrapper saves actual RSP, checks actual CR3/control flags and the
// stored top before changing RSP. The leaf uses its Win64 home space,
// returns into the wrapper, which restores RSP before returning to Rust.
#[cfg(target_os="uefi")]
core::arch::global_asm!(
    ".text",
    ".globl velix_alt_start",
    ".globl velix_alt_return",
    ".globl velix_alt_leaf",
    ".globl velix_alt_end",
    "velix_alt_start:",
    "mov r10, rsp",
    "mov [rdx], r10",
    "mov rax, cr3",
    "mov [rdx + 8], rax",
    "cmp rax, [rcx + 96]",
    "jne 3f",
    "pushfq",
    "pop rax",
    "mov [rdx + 72], rax",
    "test eax, 0x67300",
    "jne 3f",
    "mov rax, cr4",
    "bt rax, 23",
    "jc 3f",
    "cmp r8, [rcx + 368]",
    "jne 3f",
    "mov rsp, r8",
    "sub rsp, 32",
    "call velix_alt_leaf",
    "velix_alt_return:",
    "mov rsp, r10",
    "mov [rdx + 48], rsp",
    "mov rax, cr3",
    "mov [rdx + 56], rax",
    "mov eax, 1",
    "ret",
    "3:",
    "xor eax, eax",
    "ret",
    "velix_alt_leaf:",
    "mov [rdx + 16], rsp",
    "mov rax, [rsp]",
    "mov [rdx + 24], rax",
    "mov rax, [rcx + 384]",
    "mov [rdx + 32], rax",
    "mov [rsp + 8], rax",
    "mov rax, [rsp + 8]",
    "mov [rdx + 64], rax",
    "mov rax, cr3",
    "mov [rdx + 40], rax",
    "ret",
    "velix_alt_end:",
);
#[cfg(target_os="uefi")]
extern "win64"{
    fn velix_alt_start(record:*const u8,obs:*mut Observation,top:u64)->u64;
    fn velix_alt_return();
    fn velix_alt_leaf();
    fn velix_alt_end();
}
#[cfg(target_os="uefi")]
pub fn code()->(u64,u64,u64,u64){
    (velix_alt_start as *const () as u64,velix_alt_end as *const () as u64,
        velix_alt_leaf as *const () as u64,velix_alt_return as *const () as u64)
}
#[cfg(target_os="uefi")]
#[inline(always)]
pub unsafe fn probe(record:*const u8,obs:&mut Observation,top:u64)->u64{
    velix_alt_start(record,obs,top)
}
#[cfg(test)]
mod tests{
    use super::*;
    fn ctx()->Context{Context{stack:[0x300000,0x301000,0x310000,0x30ffd8],
        bsp_floor:0x201000,bsp_top:0x240000,record:0x100000,obs:0x230100,
        cr3:0x400000,cr4:0x20,flags:2,checksum:0x1234,
        start:0x500000,end:0x500090,leaf:0x500060,returned:0x500040}}
    fn sample(c:Context)->Observation{Observation{words:[0x230008,c.cr3,c.stack[3],c.returned,c.checksum,c.cr3,0x230008,c.cr3,c.checksum,2]}}
    #[test]fn valid(){let c=ctx();assert_eq!(c.validate(sample(c),1),Ok(()));}
    #[test]fn rejected_fields(){let c=ctx();for i in 0..10{let mut o=sample(c);o.words[i]^=if i==9{512}else{1};assert!(c.validate(o,1).is_err());}assert_eq!(c.validate(sample(c),0),Err(Error::Result));}
    #[test]fn buffer_overlap(){let mut c=ctx();c.obs=0x230010;assert_eq!(c.validate(sample(c),1),Err(Error::Frame));c.obs=0x300010;assert_eq!(c.check(),Err(Error::Buffer));}
    #[test]fn control_gate(){let mut c=ctx();c.flags|=512;assert_eq!(c.check(),Err(Error::Controls));c.flags=2;c.cr4|=1<<23;assert_eq!(c.check(),Err(Error::Controls));}
    #[test]fn bounds_and_code(){let mut c=ctx();c.stack[3]-=8;assert_eq!(c.check(),Err(Error::Geometry));c=ctx();c.returned=c.leaf;assert_eq!(c.check(),Err(Error::Geometry));}
}
