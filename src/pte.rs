//! Checked encoding of fresh, inactive AMD64 paging entries.
//! This intentionally does not decode arbitrary entries used by hardware.
const PAGE:u64=4096;
const ARCH_ADDRESS:u64=0x000f_ffff_ffff_f000;
const PRESENT:u64=1;
const WRITE:u64=2;
const NX:u64=1<<63;
const RX:u64=PRESENT;
const RO:u64=PRESENT|NX;
const RW:u64=PRESENT|WRITE|NX;
const TABLE:u64=PRESENT|WRITE;
// On a 4 KiB leaf PAT is bit 7 (not the large-page PS meaning).
const DEVICE_CACHE:u64=(1<<3)|(1<<4)|(1<<7);

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Error {
    PhysicalWidth(u8), NxControl, Alignment(u64), Address(u64),
    NullTable, Flags(u64), NxUnavailable, NonPresentAddress(u64), RoundTrip(u64),
    NullDevice, PatUnavailable, CacheSelector(u8), DevicePolicy(u64),
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Format {bits:u8,mask:u64,nxe:bool}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Leaf {pub physical:u64,pub permissions:u64}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct DeviceLeaf {pub physical:u64,pub selector:u8}
// The BSP's conservative cache candidate describes one contiguous device
// range. Never represents an authorization to activate the hierarchy.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct DevicePlan {start:u64,end:u64,selector:u8,kind:u8}
impl DevicePlan {
    pub fn new(format:Format,depth:u8,start:u64,end:u64,selector:u8,kind:u8,pat:bool)->Result<Self,Error>{
        let p=Self{start,end,selector,kind};
        p.validate(format,depth,pat)?;
        Ok(p)
    }
    pub fn validate(self,format:Format,depth:u8,pat:bool)->Result<(),Error>{
        let limit=match depth{4=>1u64<<47,5=>1u64<<56,_=>return Err(Error::DevicePolicy(self.start))};
        if self.start==0||self.start>=self.end||self.start%PAGE!=0||self.end%PAGE!=0||
            self.end>limit||self.end-self.start>16384*PAGE||!matches!(self.kind,0|1){
            return Err(Error::DevicePolicy(self.start));
        }
        format.encode_device(self.start,self.selector,pat)?;
        format.encode_device(self.end-PAGE,self.selector,pat)?;
        Ok(())
    }
    pub fn start(self)->u64{self.start}
    pub fn end(self)->u64{self.end}
    pub fn selector(self)->u8{self.selector}
    pub fn kind(self)->u8{self.kind}
    pub fn pages(self)->u64{(self.end-self.start)/PAGE}
    pub fn contains(self,va:u64)->bool{self.start<=va&&va<self.end}
}
impl Format {
    // Limit this format to conventional long-mode physical address widths.
    // NXE may only be set if CPUID advertises NX support.
    pub fn new(bits:u8,nx_supported:bool,nxe:bool)->Result<Self,Error> {
        if !(32..=52).contains(&bits){return Err(Error::PhysicalWidth(bits));}
        if nxe&&!nx_supported{return Err(Error::NxControl);}
        Ok(Self{bits,mask:((1u64<<bits)-1)&ARCH_ADDRESS,nxe})
    }
    pub fn bits(self)->u8 {self.bits}
    pub fn address_mask(self)->u64 {self.mask}
    fn check_address(self,physical:u64)->Result<(),Error> {
        if physical%PAGE!=0{return Err(Error::Alignment(physical));}
        if physical&!self.mask!=0{return Err(Error::Address(physical));}
        Ok(())
    }
    // Only the four exact image target policies are admitted. No W+X,
    // userspace, large-page, cache, PAT, A/D, global or software flags.
    // Nonpresent entries are canonical zero and never carry an address.
    pub fn encode_leaf(self,physical:u64,permissions:u64)->Result<u64,Error> {
        match permissions {
            0=>if physical==0{return Ok(0)}else{return Err(Error::NonPresentAddress(physical))},
            RX|RO|RW=>{},
            _=>return Err(Error::Flags(permissions)),
        }
        if permissions&NX!=0&&!self.nxe{return Err(Error::NxUnavailable);}
        self.check_address(physical)?;
        Ok(physical|permissions)
    }
    pub fn decode_leaf(self,word:u64)->Result<Leaf,Error> {
        let physical=word&ARCH_ADDRESS;
        let permissions=word&!ARCH_ADDRESS;
        let result=Leaf{physical,permissions};
        // Re-run the exact encoder. Bits 52..62 or out-of-width physical
        // bits are errors, never silently masked to a different address.
        if self.encode_leaf(physical,permissions)?!=word{return Err(Error::RoundTrip(word));}
        Ok(result)
    }
    // Distinct codec for detached supervisor RW/NX device leaves.
    // The caller must separately establish the effective UC/WC policy and
    // ownership; selector alone cannot prove either. Keep image/table
    // decoders strict so device cache flags cannot leak into their plan.
    pub fn encode_device(self,physical:u64,selector:u8,pat:bool)->Result<u64,Error>{
        if !pat{return Err(Error::PatUnavailable);}
        if !self.nxe{return Err(Error::NxUnavailable);}
        if selector>=8{return Err(Error::CacheSelector(selector));}
        if physical==0{return Err(Error::NullDevice);}
        self.check_address(physical)?;
        let cache=((selector as u64&3)<<3)|((selector as u64&4)<<5);
        Ok(physical|RW|cache)
    }
    pub fn decode_device(self,word:u64,pat:bool)->Result<DeviceLeaf,Error>{
        let physical=word&ARCH_ADDRESS;
        let flags=word&!ARCH_ADDRESS;
        // Exact RW/NX supervisor policy plus only the three cache bits.
        if flags&!DEVICE_CACHE!=RW{return Err(Error::Flags(flags));}
        let selector=(((flags>>3)&3)|((flags>>5)&4)) as u8;
        if self.encode_device(physical,selector,pat)?!=word{return Err(Error::RoundTrip(word));}
        Ok(DeviceLeaf{physical,selector})
    }
    pub fn verify_device(self,word:u64,physical:u64,selector:u8,pat:bool)->Result<(),Error>{
        let leaf=self.decode_device(word,pat)?;
        if leaf.physical!=physical||leaf.selector!=selector{return Err(Error::DevicePolicy(physical));}
        Ok(())
    }
    // Supersets of the supervisor leaf permissions: P|RW, U/S=0, NX=0,
    // PS=0. Descendant leaf entries can then restrict write and execution.
    // The target table address must be nonzero and page-aligned.
    pub fn encode_table(self,physical:u64)->Result<u64,Error> {
        if physical==0{return Err(Error::NullTable);}
        self.check_address(physical)?;
        Ok(physical|TABLE)
    }
    pub fn decode_table(self,word:u64)->Result<u64,Error> {
        let flags=word&!ARCH_ADDRESS;
        if flags!=TABLE{return Err(Error::Flags(flags));}
        let physical=word&ARCH_ADDRESS;
        if self.encode_table(physical)?!=word{return Err(Error::RoundTrip(word));}
        Ok(physical)
    }
}
/// FNV-1a over eight little-endian bytes of the address, then eight bytes
/// of the encoded word, in observation order. Diagnostic, not cryptographic.
#[derive(Clone,Copy,Debug)]
pub struct Digest(u64);
impl Digest {
    pub fn new()->Self {Self(0xcbf2_9ce4_8422_2325)}
    pub fn observe(&mut self,address:u64,word:u64) {
        for b in address.to_le_bytes().into_iter().chain(word.to_le_bytes()) {
            self.0=(self.0^u64::from(b)).wrapping_mul(0x100_0000_01b3);
        }
    }
    pub fn value(self)->u64 {self.0}
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn physical_width_and_boundaries() {
        for bits in [32,36,40,48,52] {
            let f=Format::new(bits,true,true).unwrap();
            let top=(1u64<<bits)-PAGE;
            assert_eq!(f.bits(),bits);
            assert_eq!(f.address_mask(),top);
            assert_eq!(f.encode_leaf(top,RO),Ok(top|RO));
            assert_eq!(f.decode_leaf(top|RO),Ok(Leaf{physical:top,permissions:RO}));
            assert_eq!(f.encode_leaf(top+PAGE,RX),Err(Error::Address(top+PAGE)));
            assert_eq!(f.decode_leaf((top+PAGE)|RX),if bits==52{Err(Error::Flags((1u64<<52)|RX))}else{Err(Error::Address(top+PAGE))});
            assert_eq!(f.encode_table(top),Ok(top|TABLE));
            assert_eq!(f.decode_table(top|TABLE),Ok(top));
        }
        for bits in [0,31,53,64,255] {assert_eq!(Format::new(bits,true,true),Err(Error::PhysicalWidth(bits)));}
        assert_eq!(Format::new(40,false,true),Err(Error::NxControl));
    }
    #[test] fn exact_leaf_policies_and_zero_frame() {
        let f=Format::new(40,true,true).unwrap();
        for physical in [0,0x1000,0x1234_5678_9000u64&f.address_mask()] {
            for permissions in [RX,RO,RW] {
                let w=f.encode_leaf(physical,permissions).unwrap();
                assert_eq!(w,physical|permissions);
                assert_eq!(f.decode_leaf(w),Ok(Leaf{physical,permissions}));
            }
        }
        assert_eq!(f.encode_leaf(0,0),Ok(0));
        assert_eq!(f.decode_leaf(0),Ok(Leaf{physical:0,permissions:0}));
        assert_eq!(f.encode_leaf(0x1000,0),Err(Error::NonPresentAddress(0x1000)));
        assert_eq!(f.decode_leaf(0x1000),Err(Error::NonPresentAddress(0x1000)));
    }
    #[test] fn rejects_alignment_wx_and_unapproved_bits() {
        let f=Format::new(48,true,true).unwrap();
        assert_eq!(f.encode_leaf(0x1001,RX),Err(Error::Alignment(0x1001)));
        assert_eq!(f.encode_table(0x1234),Err(Error::Alignment(0x1234)));
        for flags in [2,3,5,7,0x81,0x21,0x41,0x101,0x1001,NX,NX|3|4,1|(1<<62)] {
            assert_eq!(f.encode_leaf(0x2000,flags),Err(Error::Flags(flags)));
        }
        for bit in [2,3,4,5,6,7,8,9,10,11,52,53,62] {
            let flags=RX|(1u64<<bit);
            assert_eq!(f.decode_leaf(0x2000|flags),Err(Error::Flags(flags)));
        }
        assert_eq!(f.encode_leaf(1u64<<63,RX),Err(Error::Address(1u64<<63)));
    }
    #[test] fn nx_requires_cpu_and_active_control() {
        for supported in [false,true] {
            let f=Format::new(40,supported,false).unwrap();
            assert_eq!(f.encode_leaf(0x1000,RX),Ok(0x1001));
            assert_eq!(f.encode_leaf(0x1000,RO),Err(Error::NxUnavailable));
            assert_eq!(f.decode_leaf(0x1000|RW),Err(Error::NxUnavailable));
            assert_eq!(f.encode_table(0x2000),Ok(0x2003));
        }
    }
    #[test] fn only_fresh_supervisor_table_links() {
        let f=Format::new(36,true,true).unwrap();
        assert_eq!(f.encode_table(0),Err(Error::NullTable));
        assert_eq!(f.decode_table(TABLE),Err(Error::NullTable));
        for flags in [0,1,7,TABLE|(1<<7),TABLE|NX,TABLE|(1<<5),TABLE|(1<<52)] {
            assert_eq!(f.decode_table(0x2000|flags),Err(Error::Flags(flags)));
        }
        assert_eq!(f.decode_table((1<<36)|TABLE),Err(Error::Address(1<<36)));
        assert_eq!(f.decode_table(0x1234_5000|TABLE),Ok(0x1234_5000));
    }
    #[test] fn device_all_selectors_and_widths(){
        for width in [32,40,52]{
            let f=Format::new(width,true,true).unwrap();
            let pa=(1u64<<width)-PAGE;
            for (selector,cache) in [0u64,8,16,24,128,136,144,152].into_iter().enumerate(){
                let selector=selector as u8;
                let w=f.encode_device(pa,selector,true).unwrap();
                assert_eq!(w,pa|RW|cache);
                assert_eq!(f.decode_device(w,true),Ok(DeviceLeaf{physical:pa,selector}));
                assert_eq!(f.verify_device(w,pa,selector,true),Ok(()));
                if selector!=0{assert!(f.decode_leaf(w).is_err());}
                assert!(f.decode_table(w).is_err());
            }
        }
    }
    #[test] fn device_requires_pat_nx_and_physical_range(){
        let f=Format::new(40,true,true).unwrap();
        assert_eq!(f.encode_device(4096,0,false),Err(Error::PatUnavailable));
        assert_eq!(f.decode_device(4096|RW,false),Err(Error::PatUnavailable));
        assert_eq!(Format::new(40,true,false).unwrap().encode_device(4096,0,true),Err(Error::NxUnavailable));
        assert_eq!(f.encode_device(0,0,true),Err(Error::NullDevice));
        assert_eq!(f.encode_device(4097,0,true),Err(Error::Alignment(4097)));
        assert_eq!(f.encode_device(1<<40,0,true),Err(Error::Address(1<<40)));
        assert_eq!(f.encode_device(4096,8,true),Err(Error::CacheSelector(8)));
    }
    #[test] fn device_rejects_all_unapproved_flags_and_wrong_policy(){
        let f=Format::new(40,true,true).unwrap();
        let w=f.encode_device(0x80000000,7,true).unwrap();
        for bit in [2,5,6,8,9,10,11,52,53,62]{
            assert!(matches!(f.decode_device(w|(1u64<<bit),true),Err(Error::Flags(_))));
        }
        for required in [1,2,NX]{assert!(matches!(f.decode_device(w&!required,true),Err(Error::Flags(_))));}
        assert_eq!(f.verify_device(w,0x80000000,6,true),Err(Error::DevicePolicy(0x80000000)));
        assert_eq!(f.verify_device(w,0x80001000,7,true),Err(Error::DevicePolicy(0x80001000)));
        assert_eq!(f.decode_device(w|(1<<40),true),Err(Error::Address(0x80000000|(1<<40))));
    }
    #[test] fn device_plan_requires_bounded_aligned_safe_candidate(){
        let f=Format::new(40,true,true).unwrap();
        let p=DevicePlan::new(f,4,0x80000000,0x803e8000,7,0,true).unwrap();
        assert_eq!((p.start(),p.end(),p.pages(),p.selector(),p.kind()),(0x80000000,0x803e8000,1000,7,0));
        assert!(p.contains(p.end()-PAGE)&&!p.contains(p.end()));
        assert!(DevicePlan::new(f,4,0x80000000,0x84001000,0,0,true).is_err());
        assert!(DevicePlan::new(f,4,0x80000001,0x80002000,0,0,true).is_err());
        assert!(DevicePlan::new(f,4,0x80000000,0x80002000,0,6,true).is_err());
        assert!(DevicePlan::new(f,4,0x80000000,0x80002000,8,0,true).is_err());
        assert!(DevicePlan::new(f,4,(1<<40)-4096,(1<<40)+4096,0,0,true).is_err());
        assert!(DevicePlan::new(f,4,0x80000000,0x80002000,0,0,false).is_err());
        let f=Format::new(52,true,true).unwrap();
        assert!(DevicePlan::new(f,4,1<<48,(1<<48)+PAGE,0,1,true).is_err());
        assert!(DevicePlan::new(f,5,1<<48,(1<<48)+PAGE,0,1,true).is_ok());
    }
    #[test] fn digest_is_ordered_little_endian() {
        let mut d=Digest::new();
        d.observe(0,0);
        // FNV-1a of sixteen zero bytes.
        assert_eq!(d.value(),0x8820_1fb9_60ff_6465);
        let mut a=Digest::new();a.observe(0x1000,0x1001);a.observe(0x2000,0x2003);
        let mut b=Digest::new();b.observe(0x2000,0x2003);b.observe(0x1000,0x1001);
        assert_ne!(a.value(),b.value());
    }
}
