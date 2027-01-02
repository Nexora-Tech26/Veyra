//! Locked, uncalled round-trip CR3 executor. The public entry jumps to
//! reject; the body is linked only to audit the exact future instruction
//! path. Do not expose a callable body or unlock this gate in this stage.
pub const OFFSETS:[u64;9]=[0,2,60,63,67,70,90,96,98];
pub const BYTES:u64=98;
pub const MODE_MASK:u64=0x1c20080; // PGE, PCIDE, PKE, CET, PKS
pub const FLAGS_MASK:u64=0x67300;
pub const DEFERRED:u64=0x700;
pub const UNSUPPORTED:u64=0x4000;
pub const LOCKED:u64=0x8000;
const EXPECTED:[u8;BYTES as usize]=[
    0xeb,0x58,0x48,0x85,0xd2,0x74,0x53,0xf7,0xc2,0xff,0x0f,0x00,0x00,0x75,
    0x4b,0x48,0x39,0xd1,0x74,0x46,0x0f,0x20,0xd8,0x48,0x39,0xc8,0x75,0x3e,
    0xf7,0xc1,0xff,0x0f,0x00,0x00,0x75,0x36,0x0f,0x20,0xe0,0x4c,0x39,0xc0,
    0x75,0x2e,0xa9,0x80,0x00,0xc2,0x01,0x75,0x27,0x9c,0x58,0xa9,0x00,0x73,
    0x06,0x00,0x75,0x1e,0x0f,0x22,0xda,0x41,0x0f,0x20,0xd9,0x0f,0x22,0xd9,
    0x0f,0x20,0xd8,0x48,0x39,0xc8,0x75,0x12,0xb8,0x00,0x00,0x00,0x00,0x49,
    0x39,0xd1,0x0f,0x94,0xc0,0xc3,0xb8,0x00,0x00,0x00,0x00,0xc3,0x0f,0x0b,
];
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Error {Geometry,Mapping,Encoding,Policy,Changed}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Code(pub [u64;9]);
impl Code{
    pub fn check(self)->Result<(),Error>{
        let start=self.0[0];
        if start==0||self.0[8]>1<<56||self.0.iter().zip(OFFSETS).any(|(&addr,off)|start.checked_add(off)!=Some(addr)){
            return Err(Error::Geometry);
        }
        Ok(())
    }
    // Require mapping before the first byte read, and compare every byte.
    // The pinned instruction sequence includes the entry lock, every branch
    // displacement, both CR3 writes and the register-only interval.
    pub fn audit(self,mapped:impl FnOnce(u64,u64)->bool,mut read:impl FnMut(u64)->u8)->Result<u64,Error>{
        self.check()?;
        if !mapped(self.0[0],BYTES){return Err(Error::Mapping);}
        let mut h=0xcbf29ce484222325u64;
        for (i,&expected) in EXPECTED.iter().enumerate(){
            let b=read(self.0[0]+i as u64);
            if b!=expected{return Err(Error::Encoding);}
            h=(h^u64::from(b)).wrapping_mul(0x100000001b3);
        }
        Ok(h)
    }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Policy{
    pub blockers:u64,pub root:u64,pub target:u64,pub cr4:u64,pub view:u64,pub flags:u64,pub steps:u64,pub width:u8
}
impl Policy{
    pub fn gate(self)->Result<u64,Error>{
        if self.blockers&DEFERRED!=DEFERRED||self.blockers&!0x373f!=0||!(32..=52).contains(&self.width){
            return Err(Error::Policy);
        }
        let mask=((1u64<<self.width)-1)&!4095;
        let compatible=self.root!=0&&self.target!=0&&self.root!=self.target&&
            (self.root|self.target)&!mask==0&&self.cr4==self.view&&self.cr4&MODE_MASK==0&&
            self.flags&FLAGS_MASK==0&&self.flags&2!=0&&self.steps==1;
        Ok(self.blockers|LOCKED|if compatible{0}else{UNSUPPORTED})
    }
}
// No call signature or invocation exists: these are addresses for inspection.
#[cfg(target_os="uefi")]
core::arch::global_asm!(include_str!("switch_executor.S"));
#[cfg(target_os="uefi")]
extern "C"{
    static velix_switch_start:u8;static velix_switch_body:u8;static velix_switch_load:u8;
    static velix_switch_sample:u8;static velix_switch_restore:u8;static velix_switch_restored:u8;
    static velix_switch_reject:u8;static velix_switch_trap:u8;static velix_switch_end:u8;
}
#[cfg(target_os="uefi")]
pub fn linked()->Code{
    unsafe { Code([core::ptr::addr_of!(velix_switch_start) as u64,core::ptr::addr_of!(velix_switch_body) as u64,
        core::ptr::addr_of!(velix_switch_load) as u64,core::ptr::addr_of!(velix_switch_sample) as u64,
        core::ptr::addr_of!(velix_switch_restore) as u64,core::ptr::addr_of!(velix_switch_restored) as u64,
        core::ptr::addr_of!(velix_switch_reject) as u64,core::ptr::addr_of!(velix_switch_trap) as u64,
        core::ptr::addr_of!(velix_switch_end) as u64]) }
}
#[cfg(test)]
mod tests{
    use super::*;
    fn code()->Code{Code(OFFSETS.map(|v|0x4fe0+v))}
    fn policy()->Policy{Policy{blockers:DEFERRED,root:0x1000,target:0x2000,cr4:0x668,view:0x668,flags:2,steps:1,width:40}}
    #[test]fn exact_bytes_and_cross_page(){let c=code();assert!(c.audit(|a,n|a==0x4fe0&&n==98,|a|EXPECTED[(a-0x4fe0)as usize]).is_ok());}
    #[test]fn all_byte_changes_rejected(){let c=code();for i in 0..BYTES{assert_eq!(c.audit(|_,_|true,|a|EXPECTED[(a-0x4fe0)as usize]^(if a==0x4fe0+i{1}else{0})),Err(Error::Encoding));}}
    #[test]fn bad_mapping_no_read(){assert_eq!(code().audit(|_,_|false,|_|panic!()),Err(Error::Mapping));}
    #[test]fn all_symbol_changes_rejected(){for i in 0..9{let mut c=code();c.0[i]+=1;assert_eq!(c.audit(|_,_|panic!(),|_|panic!()),Err(Error::Geometry));}}
    #[test]fn locked_even_clean(){assert_eq!(policy().gate(),Ok(DEFERRED|LOCKED));}
    #[test]fn unsupported_never_eligible(){let p=policy();for x in [Policy{cr4:p.cr4|128,..p},Policy{view:p.view|128,..p},Policy{flags:514,..p},Policy{target:p.root,..p},Policy{target:1<<40,..p},Policy{steps:0,..p}]{assert_eq!(x.gate(),Ok(DEFERRED|LOCKED|UNSUPPORTED));}}
    #[test]fn preserves_all_prerequisites(){let p=Policy{blockers:DEFERRED|6,steps:0,..policy()};assert_eq!(p.gate(),Ok(DEFERRED|LOCKED|UNSUPPORTED|6));assert_eq!(Policy{blockers:0,..p}.gate(),Err(Error::Policy));}
}
