//! Read-only execution continuity checks for the detached address space.
//! A successful audit is not permission to load CR3.
const PAGE:u64=4096;
const NX:u64=1<<63;
pub const MIN_STACK_HEADROOM:u64=16384;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Role {Rx,Ro,Rw}
impl Role{
    pub fn flags(self)->u64{match self{Self::Rx=>1,Self::Ro=>1|NX,Self::Rw=>3|NX}}
    pub fn label(self)->&'static str{match self{Self::Rx=>"rx",Self::Ro=>"ro",Self::Rw=>"rw"}}
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Page {pub physical:u64,pub read:bool,pub write:bool,pub execute:bool,pub target_physical:u64,pub target_flags:u64}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Error {Range,Missing(u64),Inherited(u64),Target(u64),Stack,DescriptorRegisters,Gdt,Tss,Gate(u16),VectorOrder,Changed}
pub fn range(start:u64,bytes:u64,role:Role,mut lookup:impl FnMut(u64)->Option<Page>)->Result<u64,Error>{
    let end=start.checked_add(bytes).ok_or(Error::Range)?;
    if start==0||bytes==0||end>1u64<<56{return Err(Error::Range);}
    let lo=start&!(PAGE-1);
    let hi=end.checked_add(PAGE-1).ok_or(Error::Range)?&!(PAGE-1);
    if hi-lo>1024*PAGE{return Err(Error::Range);}
    for va in (lo..hi).step_by(PAGE as usize){
        let p=lookup(va).ok_or(Error::Missing(va))?;
        if p.physical!=va||!p.read||role==Role::Rw&&!p.write||role==Role::Rx&&!p.execute{return Err(Error::Inherited(va));}
        if p.target_physical!=va||p.target_flags!=role.flags(){return Err(Error::Target(va));}
    }
    Ok((hi-lo)/PAGE)
}
pub fn stack(base:u64,top:u64,rsp:u64,guard:u64)->Result<u64,Error>{
    let floor=base.checked_add(guard).ok_or(Error::Stack)?;
    if base==0||base%PAGE!=0||guard!=PAGE||top.checked_sub(base)!=Some(256*1024)||
        rsp%16!=0||rsp>=top||rsp<floor||rsp-floor<MIN_STACK_HEADROOM{return Err(Error::Stack);}
    Ok(rsp-floor)
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Registers {pub gdt:u64,pub gdtr_limit:u16,pub idt:u64,pub idtr_limit:u16,pub tr:u16,pub cs:u16,pub ss:u16}
impl Registers{
    pub fn validate(self,gdt:u64,idt:u64)->Result<(),Error>{
        if self.gdt!=gdt||self.idt!=idt||self.gdtr_limit!=39||self.idtr_limit!=4095||self.tr!=24||self.cs!=8||self.ss!=16{return Err(Error::DescriptorRegisters);}
        Ok(())
    }
}
pub fn gdt(words:[u64;5],tss:u64)->Result<(),Error>{
    // Accessed bits on code/data may be set by the CPU; LTR must have
    // turned the available 64-bit TSS descriptor into a busy descriptor.
    let busy=103|((tss&0xffffff)<<16)|(0x8bu64<<40)|(((tss>>24)&255)<<56);
    if words[0]!=0||words[1]&!(1<<40)!=0x00af9a000000ffff||words[2]&!(1<<40)!=0x00cf92000000ffff||
        words[3]!=busy||words[4]!=tss>>32{return Err(Error::Gdt);}
    Ok(())
}
pub fn tss(bytes:&[u8;104],emergency_top:u64)->Result<(),Error>{
    let top=u64::from_le_bytes(bytes[36..44].try_into().unwrap());
    // RSP0..2 are not used in the current CPL0-only kernel; IST1 is the
    // only installed emergency stack. I/O bitmap starts beyond the limit.
    if emergency_top==0||emergency_top%16!=0||top!=emergency_top||
        bytes[..36].iter().chain(&bytes[44..102]).any(|&v|v!=0)||
        u16::from_le_bytes(bytes[102..104].try_into().unwrap())!=104{return Err(Error::Tss);}
    Ok(())
}
pub fn gate(index:u16,lo:u64,hi:u64,expected:u64)->Result<u64,Error>{
    let target=(lo&0xffff)|((lo>>32)&0xffff0000)|(hi<<32);
    let want_lo=(expected&0xffff)|(8<<16)|((if index==8{1u64}else{0})<<32)|(0x8eu64<<40)|((expected&0xffff0000)<<32);
    if index>=256||expected==0||expected>=1<<56||lo!=want_lo||hi!=expected>>32||target!=expected{return Err(Error::Gate(index));}
    Ok(target)
}
#[cfg(test)]
mod tests{
    use super::*;
    fn page(va:u64,r:Role)->Page{Page{physical:va,read:true,write:true,execute:true,target_physical:va,target_flags:r.flags()}}
    #[test]fn unaligned_extent(){assert_eq!(range(0x1ff0,32,Role::Rw,|v|Some(page(v,Role::Rw))),Ok(2));}
    #[test]fn missing_final_page(){assert_eq!(range(0x1000,8192,Role::Rw,|v|(v!=0x2000).then(||page(v,Role::Rw))),Err(Error::Missing(0x2000)));}
    #[test]fn inherited_permission(){assert_eq!(range(0x1000,1,Role::Rx,|v|Some(Page{execute:false,..page(v,Role::Rx)})),Err(Error::Inherited(0x1000)));}
    #[test]fn candidate_alias_and_wx(){for p in [Page{target_physical:0x2000,..page(0x1000,Role::Rx)},Page{target_flags:3,..page(0x1000,Role::Rx)}]{assert_eq!(range(0x1000,1,Role::Rx,|_|Some(p)),Err(Error::Target(0x1000)));}}
    #[test]fn bad_extent(){for (a,n) in [(0,1),(u64::MAX,2),(4096,0),(4096,1025*4096)]{assert_eq!(range(a,n,Role::Ro,|_|panic!()),Err(Error::Range));}}
    #[test]fn headroom(){assert_eq!(stack(4096,266240,32768,4096),Ok(24576));for sp in [8192,12288,266240,32769]{assert_eq!(stack(4096,266240,sp,4096),Err(Error::Stack));}}
    #[test]fn descriptor_registers(){let r=Registers{gdt:4096,gdtr_limit:39,idt:8192,idtr_limit:4095,tr:24,cs:8,ss:16};assert_eq!(r.validate(4096,8192),Ok(()));assert_eq!(Registers{tr:16,..r}.validate(4096,8192),Err(Error::DescriptorRegisters));}
    #[test]fn busy_tss(){let t=0x123456789abcu64;let mut w=[0,0x00af9b000000ffff,0x00cf93000000ffff,103|((t&0xffffff)<<16)|(0x8bu64<<40)|(((t>>24)&255)<<56),t>>32];assert_eq!(gdt(w,t),Ok(()));w[3]^=2<<40;assert_eq!(gdt(w,t),Err(Error::Gdt));}
    #[test]fn ist(){let mut b=[0;104];b[36..44].copy_from_slice(&0x9000u64.to_le_bytes());b[102]=104;assert_eq!(tss(&b,0x9000),Ok(()));b[44]=1;assert_eq!(tss(&b,0x9000),Err(Error::Tss));}
    #[test]fn gate_flags_and_reserved(){let a=0x123456789au64;let lo=(a&65535)|(8<<16)|(1u64<<32)|(0x8eu64<<40)|((a&0xffff0000)<<32);assert_eq!(gate(8,lo,a>>32,a),Ok(a));assert_eq!(gate(9,lo,a>>32,a),Err(Error::Gate(9)));assert_eq!(gate(8,lo,(a>>32)|1<<32,a),Err(Error::Gate(8)));}
}
