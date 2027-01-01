//! Loaded EFI image extent, copied as integer metadata before firmware exit.
//! No address from this record is ever dereferenced.
pub const PAGE: u64 = 4096;
pub const WIRE_BYTES: usize = 32;
pub const REVISION: u32 = 0x1000;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Error { Protocol, Range, Integrity, Layout, NotRetained, OutsideImage, FreeOverlap, InvalidFreeRange }

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Image {
    base: u64,
    bytes: u64,
    revision: u32,
}
impl Image {
    pub fn new(base:u64,bytes:u64,revision:u32,code:u32,data:u32)->Result<Self,Error> {
        // EFI application: EfiLoaderCode and EfiLoaderData. No runtime driver.
        if revision != REVISION || code!=1 || data!=2 { return Err(Error::Protocol); }
        if base==0 || base%PAGE!=0 || bytes==0 { return Err(Error::Range); }
        let end=base.checked_add(bytes).ok_or(Error::Range)?;
        if end%PAGE!=0 { (end&!(PAGE-1)).checked_add(PAGE).ok_or(Error::Range)?; }
        Ok(Self{base,bytes,revision})
    }
    pub fn base(self)->u64 { self.base }
    pub fn bytes(self)->u64 { self.bytes }
    pub fn end(self)->u64 { self.base+self.bytes }
    pub fn page_end(self)->u64 {
        let end=self.end();
        if end%PAGE==0 { end } else { (end&!(PAGE-1))+PAGE }
    }
    pub fn pages(self)->u64 { (self.page_end()-self.base)/PAGE }
    // Exact byte containment, excluding final partial-page padding.
    pub fn contains(self,base:u64,bytes:u64)->bool {
        bytes!=0 && base>=self.base && base.checked_add(bytes).is_some_and(|end|end<=self.end())
    }
    pub fn contains_page(self,base:u64)->bool {
        base%PAGE==0 && self.base<=base && base<self.page_end()
    }
    pub fn check_retained(self,covered:impl FnOnce(u64,u64)->bool)->Result<(),Error> {
        if covered(self.base,self.pages()*PAGE) { Ok(()) } else { Err(Error::NotRetained) }
    }
    pub fn check_free(self,free:impl IntoIterator<Item=(u64,u64)>)->Result<(),Error> {
        for (start,end) in free {
            if start>=end || start%PAGE!=0 || end%PAGE!=0 { return Err(Error::InvalidFreeRange); }
            if start<self.page_end() && self.base<end { return Err(Error::FreeOverlap); }
        }
        Ok(())
    }
    pub fn encode(self)->[u8;WIRE_BYTES] {
        let mut wire=[0;WIRE_BYTES];
        wire[..8].copy_from_slice(&self.base.to_le_bytes());
        wire[8..16].copy_from_slice(&self.bytes.to_le_bytes());
        wire[16..20].copy_from_slice(&self.revision.to_le_bytes());
        wire[20..24].copy_from_slice(&1u32.to_le_bytes());
        wire[24..28].copy_from_slice(&2u32.to_le_bytes());
        let hash=checksum(&wire[..28]);
        wire[28..32].copy_from_slice(&hash.to_le_bytes());
        wire
    }
    pub fn decode(wire:&[u8])->Result<Self,Error> {
        if wire.len()!=WIRE_BYTES { return Err(Error::Layout); }
        let word=|i|u32::from_le_bytes(wire[i..i+4].try_into().unwrap());
        if word(28)!=checksum(&wire[..28]) { return Err(Error::Integrity); }
        Self::new(u64::from_le_bytes(wire[..8].try_into().unwrap()),
                  u64::from_le_bytes(wire[8..16].try_into().unwrap()),word(16),word(20),word(24))
    }
}
fn checksum(data:&[u8])->u32 {
    data.iter().fold(0x811c9dc5u32,|v,&b|(v^b as u32).wrapping_mul(0x01000193))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample()->Image { Image::new(0x10000,0x3100,REVISION,1,2).unwrap() }
    #[test]
    fn exact_extent_and_rounded_pages() {
        let i=sample();
        assert_eq!((i.base(),i.bytes(),i.end(),i.page_end(),i.pages()),(0x10000,0x3100,0x13100,0x14000,4));
        assert!(i.contains(0x13000,0x100) && !i.contains(0x13000,0x101));
        assert!(i.contains_page(0x13000) && !i.contains_page(0x14000) && !i.contains_page(0x13001));
        assert!(!i.contains(0x10000,0) && !i.contains(0xffff,1) && !i.contains(u64::MAX,2));
        let j=Image::new(0x10000,0x3000,REVISION,1,2).unwrap();
        assert_eq!(j.pages(),3);
    }
    #[test]
    fn rejects_invalid_protocol_layout_and_overflow() {
        for (r,c,d) in [(0,1,2),(REVISION,2,2),(REVISION,1,7)] {
            assert_eq!(Image::new(0x1000,1,r,c,d),Err(Error::Protocol));
        }
        for (a,n) in [(0,1),(1,1),(0x1000,0),(u64::MAX-4095,4096),(u64::MAX-4095,1)] {
            assert_eq!(Image::new(a,n,REVISION,1,2),Err(Error::Range));
        }
    }
    #[test]
    fn wire_roundtrip_and_integrity() {
        let i=sample();let w=i.encode();
        assert_eq!(Image::decode(&w),Ok(i));
        for offset in 0..WIRE_BYTES {
            let mut bad=w;bad[offset]^=1;
            assert_eq!(Image::decode(&bad),Err(Error::Integrity));
        }
        assert_eq!(Image::decode(&w[..31]),Err(Error::Layout));
        let mut bad=w;bad[20..24].copy_from_slice(&7u32.to_le_bytes());
        let hash=checksum(&bad[..28]);bad[28..].copy_from_slice(&hash.to_le_bytes());
        assert_eq!(Image::decode(&bad),Err(Error::Protocol));
    }
    #[test]
    fn full_page_range_and_free_plan() {
        let i=sample();
        assert_eq!(i.check_retained(|a,n|a==0x10000 && n==0x4000),Ok(()));
        assert_eq!(i.check_retained(|_,n|n<0x4000),Err(Error::NotRetained));
        assert_eq!(i.check_free([(0xf000,0x10000),(0x14000,0x15000)]),Ok(()));
        assert_eq!(i.check_free([(0x13000,0x14000)]),Err(Error::FreeOverlap));
        assert_eq!(i.check_free([(0xf000,0x15000)]),Err(Error::FreeOverlap));
        assert_eq!(i.check_free([(0xf001,0x10000)]),Err(Error::InvalidFreeRange));
    }
}
