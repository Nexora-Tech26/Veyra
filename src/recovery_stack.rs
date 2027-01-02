//! Dedicated transition stack storage and post-return frame verification.
pub const BYTES:u64=64*1024;
pub const PAGE:u64=4096;
const WORDS:usize=(BYTES/8) as usize;
pub const GUARD_WORDS:usize=(PAGE/8) as usize;
pub const FRAME_BYTES:u64=40;
const MARKERS:[u64;5]=[0x564c585246524d31,0x1111111111111111,0x2222222222222222,0x3333333333333333,0x4444444444444444];
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Error {Geometry,Ownership,Mapping,GuardMapping(u64),UsableMapping(u64),Dirty(u64),Canary(u64),Frame,Changed}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Geometry{pub base:u64,pub floor:u64,pub top:u64,pub entry:u64}
impl Geometry{
    pub fn new(base:u64,top:u64,old_rsp:u64)->Result<Self,Error>{
        if base==0||base%PAGE!=0||top.checked_sub(base)!=Some(BYTES)||top>1u64<<56||
            old_rsp==0||(base..top).contains(&old_rsp)||old_rsp%16!=0{return Err(Error::Geometry);}
        let floor=base+PAGE;
        let entry=top-FRAME_BYTES;
        if entry%16!=8||entry-floor<16384{return Err(Error::Geometry);}
        Ok(Self{base,floor,top,entry})
    }
}
pub fn canary(i:usize)->u64{0x564c585253544b31^((i as u64).wrapping_mul(0x9e3779b97f4a7c15))}
#[repr(C,align(4096))]
pub struct Storage([u64;WORDS]);
impl Storage{
    pub const fn new()->Self{Self([0;WORDS])}
    // Caller proves exclusive, retained, accessible backing.
    pub unsafe fn initialize(ptr:*mut Self)->Result<(),Error>{
        let p=ptr.cast::<u64>();
        for i in 0..WORDS{if p.add(i).read_volatile()!=0{return Err(Error::Dirty(i as u64));}}
        for i in 0..GUARD_WORDS{p.add(i).write_volatile(canary(i));}
        Self::verify(ptr)
    }
    pub unsafe fn verify(ptr:*const Self)->Result<(),Error>{
        let p=ptr.cast::<u64>();
        for i in 0..WORDS{
            let v=p.add(i).read_volatile();
            if i<GUARD_WORDS{if v!=canary(i){return Err(Error::Canary(i as u64));}}
            else if v!=0{return Err(Error::Dirty(i as u64));}
        }
        Ok(())
    }
    // After the audited assembly has restored the BSP RSP, inspect its
    // real return/home-space frame and clear the only allowed writes.
    pub unsafe fn finish_leaf(ptr:*mut Self,g:Geometry,ret:u64,sum:u64)->Result<[u64;5],Error>{
        if g.base!=ptr as u64||g.top.checked_sub(g.base)!=Some(BYTES)||g.floor!=g.base+PAGE||
            g.entry!=g.top-FRAME_BYTES{return Err(Error::Geometry);}
        let p=ptr.cast::<u64>().add(WORDS-5);
        let mut read=[0;5];
        for (i,w) in read.iter_mut().enumerate(){*w=p.add(i).read_volatile();}
        if read!=[ret,sum,0,0,0]{return Err(Error::Frame);}
        for i in 0..5{p.add(i).write_volatile(0);}
        Self::verify(ptr)?;
        Ok(read)
    }
    pub unsafe fn probe(ptr:*mut Self,g:Geometry)->Result<[u64;5],Error>{
        if g.base!=ptr as u64||g.top.checked_sub(g.base)!=Some(BYTES)||g.floor!=g.base+PAGE||
            g.entry!=g.top-FRAME_BYTES{return Err(Error::Geometry);}
        Self::verify(ptr)?;
        let p=ptr.cast::<u64>().add(WORDS-5);
        for (i,w) in MARKERS.iter().enumerate(){p.add(i).write_volatile(*w);}
        let mut read=[0;5];
        for (i,w) in read.iter_mut().enumerate(){*w=p.add(i).read_volatile();}
        for i in 0..5{p.add(i).write_volatile(0);}
        if read!=MARKERS{return Err(Error::Frame);}
        Self::verify(ptr)?;
        Ok(read)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn geometry(){
        let g=Geometry::new(0x10000,0x20000,0x30000).unwrap();
        assert_eq!((g.floor,g.entry,g.entry%16),(0x11000,0x1ffd8,8));
        for (a,b,s) in [(0,0x10000,0x30000),(0x10001,0x20001,0x30000),(0x10000,0x21000,0x30000),(0x10000,0x20000,0x11000),(0x10000,0x20000,0x30008)]{assert_eq!(Geometry::new(a,b,s),Err(Error::Geometry));}
    }
    #[test]fn data_probe_scrubs(){
        let mut s=Storage::new();let p=&mut s as *mut Storage;
        let g=Geometry::new(p as u64,p as u64+BYTES,0x30000).unwrap();
        unsafe{assert_eq!(Storage::initialize(p),Ok(()));assert_eq!(Storage::probe(p,g),Ok(MARKERS));assert_eq!(Storage::verify(p),Ok(()));}
    }
    #[test]fn finish_real_frame_shape(){
        let mut s=Storage::new();let p=&mut s as *mut Storage;
        let g=Geometry::new(p as u64,p as u64+BYTES,0x30000).unwrap();
        unsafe{Storage::initialize(p).unwrap();let f=p.cast::<u64>().add(WORDS-5);
            f.write_volatile(0x1234);f.add(1).write_volatile(0x5678);
            f.add(4).write_volatile(1);assert_eq!(Storage::finish_leaf(p,g,0x1234,0x5678),Err(Error::Frame));
            f.add(4).write_volatile(0);assert_eq!(Storage::finish_leaf(p,g,0x1234,0x5678),Ok([0x1234,0x5678,0,0,0]));
            assert_eq!(Storage::verify(p),Ok(()));}
    }
    #[test]fn rejects_dirty_and_corrupt_guard(){
        let mut s=Storage::new();let p=&mut s as *mut Storage;
        unsafe{p.cast::<u64>().add(WORDS-1).write_volatile(1);assert_eq!(Storage::initialize(p),Err(Error::Dirty((WORDS-1)as u64)));
            p.cast::<u64>().add(WORDS-1).write_volatile(0);Storage::initialize(p).unwrap();
            p.cast::<u64>().add(GUARD_WORDS-1).write_volatile(0);assert_eq!(Storage::verify(p),Err(Error::Canary((GUARD_WORDS-1)as u64)));}
    }
    #[test]fn layout(){assert_eq!(core::mem::size_of::<Storage>() as u64,BYTES);assert_eq!(core::mem::align_of::<Storage>(),4096);}
}
