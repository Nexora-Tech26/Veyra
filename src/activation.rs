//! Versioned, non-authorizing snapshot of the transition gates. No hardware
//! instructions or firmware calls; the v1 policy always retains inherited CR3.
pub const WORDS:usize=20;
pub const BYTES:u64=(WORDS*8) as u64;
const MAGIC:u64=u64::from_le_bytes(*b"VELIXAD1");
pub const PAGING:u8=1;
pub const GUARD:u8=2;
pub const CONTINUITY:u8=4;
pub const TRAMPOLINE:u8=8;
pub const ALL_AUDITS:u8=PAGING|GUARD|CONTINUITY|TRAMPOLINE;
pub const CPU:u64=1;
pub const TOPOLOGY:u64=2;
pub const MP:u64=4;
pub const RAM:u64=8;
pub const FRAMEBUFFER:u64=16;
pub const AUDIT:u64=32;
pub const AP_QUIESCENCE:u64=0x100;
pub const DURABLE_RECOVERY:u64=0x200;
pub const SWITCH_PROOF:u64=0x400;
pub const DEFERRED:u64=AP_QUIESCENCE|DURABLE_RECOVERY|SWITCH_PROOF;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Evidence{
    // CR0, CR3, CR4, EFER, masked RFLAGS, selector/width/depth
    pub controls:[u64;6],pub target:u64,pub arena_digest:u64,
    pub trampoline_receipt:u64,pub mp_receipt:u32,
    pub cpu:u32,pub topology:u32,pub mp:u32,
    pub ram_blocked:bool,pub framebuffer_blocked:bool,pub audits:u8,
}
impl Evidence{
    pub fn blockers(self)->u64 {
        DEFERRED|(if self.cpu!=0{CPU}else{0})|(if self.topology!=0{TOPOLOGY}else{0})|
        (if self.mp!=0{MP}else{0})|(if self.ram_blocked{RAM}else{0})|
        (if self.framebuffer_blocked{FRAMEBUFFER}else{0})|
        (if self.audits!=ALL_AUDITS{AUDIT}else{0})
    }
    fn check(self)->Result<(),Error>{
        let meta=self.controls[5];
        let width=(meta>>16)&255;let depth=(meta>>24)&255;
        if meta>>32!=0||!(32..=52).contains(&width)||!(4..=5).contains(&depth)||
            self.target==0||self.target&4095!=0||self.target>>width!=0||
            self.target==self.controls[1]&!4095||
            self.cpu&!0xff!=0||self.topology&!0x3f!=0||self.mp&!0x3f!=0||self.audits&!ALL_AUDITS!=0{
            return Err(Error::Fields);
        }
        // A cache audit blocker must also be carried by the CPU plan.
        if (self.ram_blocked||self.framebuffer_blocked)&&self.cpu&64==0{return Err(Error::Fields);}
        Ok(())
    }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Error {Layout,Checksum,Fields,Policy,Stale,ArenaChanged,ControlsChanged}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Record{pub words:[u64;WORDS]}
pub fn checksum(words:&[u64])->u64{
    words.iter().flat_map(|w|w.to_le_bytes()).fold(0xcbf2_9ce4_8422_2325,|h,b|(h^u64::from(b)).wrapping_mul(0x100_0000_01b3))
}
impl Record{
    pub fn new(e:Evidence)->Result<Self,Error>{
        e.check()?;
        let mut words=[0;WORDS];
        words[..3].copy_from_slice(&[MAGIC,1,BYTES]);
        words[3..9].copy_from_slice(&e.controls);
        words[9..19].copy_from_slice(&[
            e.target,e.arena_digest,e.trampoline_receipt,u64::from(e.mp_receipt),
            u64::from(e.cpu),u64::from(e.topology),u64::from(e.mp),
            u64::from(e.ram_blocked)|(u64::from(e.framebuffer_blocked)<<1),
            u64::from(e.audits),e.blockers()
        ]);
        words[19]=checksum(&words[..19]);
        Ok(Self{words})
    }
    // Parse the actual record, recalculating the policy rather than trusting
    // stored blocker bits, then bind it to the independent live evidence.
    pub fn validate(&self,expected:Evidence)->Result<u64,Error>{
        let w=&self.words;
        if w[..3]!=[MAGIC,1,BYTES]{return Err(Error::Layout);}
        if w[19]!=checksum(&w[..19]){return Err(Error::Checksum);}
        if w[12..16].iter().any(|&v|v>u64::from(u32::MAX))||w[16]&!3!=0||w[17]>255{
            return Err(Error::Fields);
        }
        let e=Evidence{controls:w[3..9].try_into().unwrap(),target:w[9],arena_digest:w[10],
            trampoline_receipt:w[11],mp_receipt:w[12] as u32,cpu:w[13] as u32,
            topology:w[14] as u32,mp:w[15] as u32,ram_blocked:w[16]&1!=0,
            framebuffer_blocked:w[16]&2!=0,audits:w[17] as u8};
        e.check()?;
        let blockers=e.blockers();
        if w[18]!=blockers||blockers&DEFERRED!=DEFERRED{return Err(Error::Policy);}
        if e!=expected{return Err(Error::Stale);}
        Ok(blockers)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    fn clean()->Evidence{Evidence{controls:[0x80010001,0x1000,0x20,0xd00,0,8|(40<<16)|(4<<24)],
        target:0x2000,arena_digest:1,trampoline_receipt:2,mp_receipt:3,cpu:0,topology:0,mp:0,
        ram_blocked:false,framebuffer_blocked:false,audits:ALL_AUDITS}}
    #[test]fn no_authorization_even_when_clean(){let e=clean();let r=Record::new(e).unwrap();assert_eq!(r.validate(e),Ok(DEFERRED));assert_eq!(r.words.len()*8,160);}
    #[test]fn aggregates_each_source(){let mut e=clean();e.cpu=64;e.topology=16;e.mp=32;e.ram_blocked=true;e.framebuffer_blocked=true;e.audits=0;
        assert_eq!(Record::new(e).unwrap().validate(e),Ok(DEFERRED|CPU|TOPOLOGY|MP|RAM|FRAMEBUFFER|AUDIT));}
    #[test]fn all_single_sources(){for (source,mask) in [(0,CPU),(1,TOPOLOGY),(2,MP),(3,RAM|CPU),(4,FRAMEBUFFER|CPU),(5,AUDIT)]{
        let mut e=clean();match source{0=>e.cpu=1,1=>e.topology=1,2=>e.mp=1,3=>{e.ram_blocked=true;e.cpu=64},4=>{e.framebuffer_blocked=true;e.cpu=64},_=>e.audits&=!GUARD}
        assert_eq!(Record::new(e).unwrap().validate(e),Ok(DEFERRED|mask));}}
    #[test]fn corruption(){let e=clean();let r=Record::new(e).unwrap();for i in 3..WORDS{let mut b=r;b.words[i]^=1;assert_eq!(b.validate(e),Err(Error::Checksum));}}
    #[test]fn stale_even_if_resealed(){let e=clean();let mut b=Record::new(e).unwrap();b.words[10]^=1;b.words[19]=checksum(&b.words[..19]);assert_eq!(b.validate(e),Err(Error::Stale));}
    #[test]fn cannot_forge_policy(){let e=clean();let mut b=Record::new(e).unwrap();b.words[18]=0;b.words[19]=checksum(&b.words[..19]);assert_eq!(b.validate(e),Err(Error::Policy));}
    #[test]fn rejects_layout_and_reserved(){let e=clean();let mut b=Record::new(e).unwrap();b.words[1]=2;assert_eq!(b.validate(e),Err(Error::Layout));let mut b=Record::new(e).unwrap();b.words[16]=4;b.words[19]=checksum(&b.words[..19]);assert_eq!(b.validate(e),Err(Error::Fields));}
    #[test]fn invalid_context(){let mut e=clean();e.target=0x1000;assert_eq!(Record::new(e),Err(Error::Fields));let mut e=clean();e.ram_blocked=true;assert_eq!(Record::new(e),Err(Error::Fields));let mut e=clean();e.topology=64;assert_eq!(Record::new(e),Err(Error::Fields));}
}
