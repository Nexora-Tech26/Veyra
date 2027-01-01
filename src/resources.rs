//! Fixed-capacity registry of the live, retained boot objects. Byte extents
//! are exact so independent objects may share a page, but never a byte.
pub const COUNT: usize = 8;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Kind { Map, Entry, Stack, Heap, Emergency, Idt, Gdt, Tss }
impl Kind {
    pub fn label(self)->&'static str {
        match self { Self::Map=>"map",Self::Entry=>"entry",Self::Stack=>"stack",
            Self::Heap=>"heap",Self::Emergency=>"emergency",Self::Idt=>"idt",
            Self::Gdt=>"gdt",Self::Tss=>"tss" }
    }
    pub fn alignment(self)->u64 {
        match self { Self::Stack|Self::Heap=>4096, Self::Entry|Self::Emergency|Self::Idt=>16,
            Self::Map|Self::Gdt=>8, Self::Tss=>1 }
    }
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Spec { pub kind:Kind, pub base:u64, pub bytes:u64 }
impl Spec {
    pub const fn new(kind:Kind,base:u64,bytes:u64)->Self { Self{kind,base,bytes} }
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Error {
    Zero(Kind), Overflow(Kind), Alignment(Kind), Duplicate(Kind),
    Overlap(Kind,Kind), NotRetained(Kind), FreeOverlap(Kind), InvalidFreeRange,
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Range { pub kind:Kind, pub start:u64, pub end:u64 }
impl Range {
    fn from_spec(s:Spec)->Result<Self,Error> {
        if s.base==0 || s.bytes==0 { return Err(Error::Zero(s.kind)); }
        if s.base%s.kind.alignment()!=0 { return Err(Error::Alignment(s.kind)); }
        let end=s.base.checked_add(s.bytes).ok_or(Error::Overflow(s.kind))?;
        Ok(Self{kind:s.kind,start:s.base,end})
    }
    pub fn bytes(self)->u64 { self.end-self.start }
    fn overlaps(self,start:u64,end:u64)->bool {
        self.start<end && start<self.end
    }
}

#[derive(Debug,PartialEq,Eq)]
pub struct Layout { ranges:[Range;COUNT] }
impl Layout {
    pub fn new(specs:[Spec;COUNT])->Result<Self,Error> {
        let first=Range::from_spec(specs[0])?;
        let mut ranges=[first;COUNT];
        for (i,s) in specs.into_iter().enumerate() {
            let r=Range::from_spec(s)?;
            for previous in &ranges[..i] {
                if r.kind==previous.kind { return Err(Error::Duplicate(r.kind)); }
                if r.overlaps(previous.start,previous.end) {
                    return Err(Error::Overlap(previous.kind,r.kind));
                }
            }
            ranges[i]=r;
        }
        // Exactly COUNT distinct variants of Kind, so none can be missing.
        Ok(Self{ranges})
    }
    pub fn ranges(&self)->&[Range;COUNT] { &self.ranges }
    pub fn bytes(&self)->u64 { self.ranges.iter().map(|r|r.bytes()).sum() }
    pub fn check_retained(&self,mut covered:impl FnMut(u64,u64)->bool)->Result<(),Error> {
        for r in &self.ranges {
            if !covered(r.start,r.bytes()) { return Err(Error::NotRetained(r.kind)); }
        }
        Ok(())
    }
    // The PMM plan uses whole 4 KiB pages. Any intersecting page is a
    // conflict, even if a small object occupies only a few of its bytes.
    pub fn check_free(&self,free:impl IntoIterator<Item=(u64,u64)>)->Result<(),Error> {
        for (start,end) in free {
            if start>=end || start%4096!=0 || end%4096!=0 { return Err(Error::InvalidFreeRange); }
            for r in &self.ranges {
                if r.overlaps(start,end) { return Err(Error::FreeOverlap(r.kind)); }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Kind::*;
    fn specs()->[Spec;COUNT] {
        [Spec::new(Map,0x10000,0x2000),Spec::new(Entry,0x12000,256),
         Spec::new(Stack,0x20000,0x4000),Spec::new(Heap,0x30000,0x1000),
         Spec::new(Emergency,0x38000,0x1000),Spec::new(Idt,0x40000,0x1000),
         Spec::new(Gdt,0x41000,40),Spec::new(Tss,0x41028,104)]
    }
    #[test]
    fn exact_extents_unsorted_and_adjacent() {
        let mut s=specs();
        s.reverse();
        let l=Layout::new(s).unwrap();
        assert_eq!(l.ranges().len(),COUNT);
        assert_eq!(l.bytes(),s.iter().map(|v|v.bytes).sum::<u64>());
        assert_eq!(l.check_retained(|_,_|true),Ok(()));
    }
    #[test]
    fn rejects_invalid_and_duplicate_specs() {
        let mut s=specs();
        s[2].bytes=0;
        assert_eq!(Layout::new(s),Err(Error::Zero(Stack)));
        s=specs();s[2].base=0;
        assert_eq!(Layout::new(s),Err(Error::Zero(Stack)));
        s=specs();s[2].base+=8;
        assert_eq!(Layout::new(s),Err(Error::Alignment(Stack)));
        s=specs();s[2].base=u64::MAX-4095;
        assert_eq!(Layout::new(s),Err(Error::Overflow(Stack)));
        s=specs();s[2].kind=Map;
        assert_eq!(Layout::new(s),Err(Error::Duplicate(Map)));
    }
    #[test]
    fn rejects_partial_contained_and_identical_overlaps() {
        for (base,bytes) in [(0x1f000,0x2000),(0x21000,0x1000),(0x20000,0x4000)] {
            let mut s=specs();
            s[3]=Spec::new(Heap,base,bytes);
            assert_eq!(Layout::new(s),Err(Error::Overlap(Stack,Heap)));
        }
        let mut s=specs();
        s[7].base=0x41027;
        assert_eq!(Layout::new(s),Err(Error::Overlap(Gdt,Tss)));
    }
    #[test]
    fn checks_entire_retained_extent() {
        let l=Layout::new(specs()).unwrap();
        let mut visited=0;
        assert_eq!(l.check_retained(|_,_|{visited+=1;true}),Ok(()));
        assert_eq!(visited,COUNT);
        assert_eq!(l.check_retained(|a,n|a!=0x20000 || n<0x4000),Err(Error::NotRetained(Stack)));
    }
    #[test]
    fn free_plan_rejects_every_intersecting_page() {
        let l=Layout::new(specs()).unwrap();
        assert_eq!(l.check_free([(0x13000,0x20000),(0x24000,0x30000)]),Ok(()));
        assert_eq!(l.check_free([(0x12000,0x13000)]),Err(Error::FreeOverlap(Entry)));
        assert_eq!(l.check_free([(0x23000,0x25000)]),Err(Error::FreeOverlap(Stack)));
        assert_eq!(l.check_free([(0x41000,0x42000)]),Err(Error::FreeOverlap(Gdt)));
        for p in [(0x1000,0x1000),(0x2000,0x1000),(1,0x1000),(0x1000,0x1001)] {
            assert_eq!(l.check_free([p]),Err(Error::InvalidFreeRange));
        }
    }
}
