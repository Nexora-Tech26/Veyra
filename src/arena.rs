//! Reserved, physically contiguous image-owned storage for an inactive
//! paging hierarchy. No type in this module changes the CPU's CR3.
pub const PAGE:u64=4096;
pub const CAPACITY:usize=64;
pub const WORDS:usize=512;
pub const BYTES:u64=PAGE*CAPACITY as u64;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Error {
    Range, FreeRange, FreeOverlap(u64), Missing(u64), Alias(u64),
    NotRetained(u64), Access(u64), Policy(u64), Inherited(u64),
    Address(u64), ActiveRootChanged, Dirty{frame:usize,slot:usize,value:u64},
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Span {base:u64,end:u64}
#[derive(Clone,Copy,Debug)]
pub struct FrameCheck {
    pub physical:u64,pub retained:bool,pub readable:bool,pub writable:bool,
    pub planned_rw:bool,pub inherited:bool,pub encodable:bool,
}
impl Span {
    pub fn new(base:u64)->Result<Self,Error> {
        if base==0||base%PAGE!=0{return Err(Error::Range);}
        Ok(Self{base,end:base.checked_add(BYTES).ok_or(Error::Range)?})
    }
    pub fn base(self)->u64 {self.base}
    pub fn end(self)->u64 {self.end}
    pub fn frames(self)->impl Iterator<Item=u64> {(self.base..self.end).step_by(PAGE as usize)}
    pub fn check_free(self,free:impl IntoIterator<Item=(u64,u64)>)->Result<(),Error> {
        for (start,end) in free {
            if start>=end||start%PAGE!=0||end%PAGE!=0{return Err(Error::FreeRange);}
            if start<self.end&&self.base<end{return Err(Error::FreeOverlap(start.max(self.base)));}
        }
        Ok(())
    }
    // Complete gate before any writes to the arena: every physical page
    // must be retained, identity-mapped, writable, reserved, and distinct
    // from all currently active hierarchy frames.
    pub fn validate(self,mut check:impl FnMut(u64)->Option<FrameCheck>)->Result<(),Error> {
        for va in self.frames() {
            let frame=check(va).ok_or(Error::Missing(va))?;
            if frame.physical!=va{return Err(Error::Alias(va));}
            if !frame.retained{return Err(Error::NotRetained(va));}
            if !frame.readable||!frame.writable{return Err(Error::Access(va));}
            if !frame.planned_rw{return Err(Error::Policy(va));}
            if frame.inherited{return Err(Error::Inherited(va));}
            if !frame.encodable{return Err(Error::Address(va));}
        }
        Ok(())
    }
}

#[repr(C,align(4096))]
#[derive(Clone,Copy)]
struct Page([u64;WORDS]);
#[repr(C)]
pub struct Arena {pages:[Page;CAPACITY]}
const _:()=assert!(core::mem::size_of::<Page>()==PAGE as usize);
const _:()=assert!(core::mem::align_of::<Arena>()==PAGE as usize);
const _:()=assert!(core::mem::size_of::<Arena>()==BYTES as usize);
impl Arena {
    pub const fn new()->Self {Self{pages:[Page([0;WORDS]);CAPACITY]}}
    // Explicit volatile stores, not an assumption about PE zero-fill.
    pub fn clear(&mut self) {
        for page in &mut self.pages {
            for word in &mut page.0 {
                unsafe {core::ptr::write_volatile(word,0);}
            }
        }
    }
    // Access only by bounded indices in the detached hierarchy builder.
    pub(crate) fn read_word(&self,frame:usize,slot:usize)->u64 {
        unsafe {core::ptr::read_volatile(&self.pages[frame].0[slot])}
    }
    pub(crate) fn write_word(&mut self,frame:usize,slot:usize,word:u64) {
        unsafe {core::ptr::write_volatile(&mut self.pages[frame].0[slot],word);}
    }
    pub fn verify_empty(&self)->Result<usize,Error> {
        let mut words=0;
        for (frame,page) in self.pages.iter().enumerate() {
            for (slot,word) in page.0.iter().enumerate() {
                let value=unsafe {core::ptr::read_volatile(word)};
                if value!=0{return Err(Error::Dirty{frame,slot,value});}
                words+=1;
            }
        }
        Ok(words)
    }
    #[cfg(feature="test-arena-dirty")]
    pub fn inject_dirty(&mut self) {
        unsafe {core::ptr::write_volatile(&mut self.pages[CAPACITY-1].0[WORDS-1],1);}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn valid(va:u64)->FrameCheck {
        FrameCheck{physical:va,retained:true,readable:true,writable:true,planned_rw:true,inherited:false,encodable:true}
    }
    #[test] fn exact_page_aligned_span() {
        let s=Span::new(0x10000).unwrap();
        assert_eq!((s.base(),s.end(),s.frames().count()),(0x10000,0x50000,CAPACITY));
        assert_eq!(s.frames().last(),Some(0x4f000));
        for base in [0,1,0x10001,u64::MAX&!4095] {assert_eq!(Span::new(base),Err(Error::Range));}
        assert_eq!(core::mem::size_of::<Arena>(),262144);
        assert_eq!(core::mem::align_of::<Arena>(),4096);
    }
    #[test] fn full_span_disjoint_from_free_plan() {
        let s=Span::new(0x10000).unwrap();
        assert_eq!(s.check_free([(0x1000,0x10000),(0x50000,0x60000)]),Ok(()));
        assert_eq!(s.check_free([(0x1000,0x11000)]),Err(Error::FreeOverlap(0x10000)));
        assert_eq!(s.check_free([(0x4f000,0x60000)]),Err(Error::FreeOverlap(0x4f000)));
        assert_eq!(s.check_free([(0x50001,0x51000)]),Err(Error::FreeRange));
    }
    #[test] fn checks_every_frame_and_last_page() {
        let s=Span::new(0x10000).unwrap();
        let mut next=s.base();
        assert_eq!(s.validate(|va|{assert_eq!(va,next);next+=PAGE;Some(valid(va))}),Ok(()));
        assert_eq!(next,s.end());
        let last=s.end()-PAGE;
        assert_eq!(s.validate(|va|(va!=last).then_some(valid(va))),Err(Error::Missing(last)));
        assert_eq!(s.validate(|va|Some(FrameCheck{physical:if va==last{va-PAGE}else{va},..valid(va)})),Err(Error::Alias(last)));
    }
    #[test] fn rejects_bad_ownership_access_and_encoding() {
        let s=Span::new(0x10000).unwrap();
        let va=s.base();
        for (f,error) in [
            (FrameCheck{retained:false,..valid(va)},Error::NotRetained(va)),
            (FrameCheck{readable:false,..valid(va)},Error::Access(va)),
            (FrameCheck{writable:false,..valid(va)},Error::Access(va)),
            (FrameCheck{planned_rw:false,..valid(va)},Error::Policy(va)),
            (FrameCheck{inherited:true,..valid(va)},Error::Inherited(va)),
            (FrameCheck{encodable:false,..valid(va)},Error::Address(va)),
        ] {
            assert_eq!(s.validate(|_|Some(f)),Err(error));
        }
    }
    #[test] fn clears_all_slots_in_real_backing() {
        let mut a=Arena::new();
        assert_eq!(a.pages.as_ptr() as usize%4096,0);
        for (i,p) in a.pages.iter_mut().enumerate() {
            for (j,w) in p.0.iter_mut().enumerate(){*w=(i*WORDS+j+1) as u64;}
        }
        assert_eq!(a.verify_empty(),Err(Error::Dirty{frame:0,slot:0,value:1}));
        a.clear();
        assert_eq!(a.verify_empty(),Ok(CAPACITY*WORDS));
        a.pages[CAPACITY-1].0[WORDS-1]=0x1234;
        assert_eq!(a.verify_empty(),Err(Error::Dirty{frame:CAPACITY-1,slot:WORDS-1,value:0x1234}));
        a.clear();
        assert_eq!(a.verify_empty(),Ok(CAPACITY*WORDS));
    }
}
