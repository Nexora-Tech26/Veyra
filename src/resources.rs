//! Fixed-capacity registry of the live, retained boot objects. Byte extents
//! are exact so independent objects may share a page, but never a byte.
pub const COUNT: usize = 11;
pub const PAGE: u64 = 4096;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Kind { Map, Entry, Stack, Heap, Emergency, Idt, Gdt, Tss, PageTables, Recovery, RecoveryStack }
impl Kind {
    pub fn label(self)->&'static str {
        match self { Self::Map=>"map",Self::Entry=>"entry",Self::Stack=>"stack",
            Self::Heap=>"heap",Self::Emergency=>"emergency",Self::Idt=>"idt",
            Self::Gdt=>"gdt",Self::Tss=>"tss",Self::PageTables=>"page_tables", Self::Recovery=>"recovery", Self::RecoveryStack=>"recovery_stack" }
    }
    pub fn alignment(self)->u64 {
        match self { Self::Stack|Self::Heap|Self::PageTables|Self::Recovery|Self::RecoveryStack=>4096, Self::Entry|Self::Emergency|Self::Idt=>16,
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
    Zero(Kind), Overflow(Kind), Alignment(Kind), Size(Kind), Duplicate(Kind),
    Overlap(Kind,Kind), NotRetained(Kind), FreeOverlap(Kind), InvalidFreeRange,
    PageOverflow(Kind), ReservationNotRetained(u64), ReservedPage(u64),
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Range { pub kind:Kind, pub start:u64, pub end:u64 }
impl Range {
    fn from_spec(s:Spec)->Result<Self,Error> {
        if s.base==0 || s.bytes==0 { return Err(Error::Zero(s.kind)); }
        if s.kind==Kind::RecoveryStack && s.bytes!=65536 { return Err(Error::Size(s.kind)); }
        if s.kind==Kind::Recovery && s.bytes!=PAGE { return Err(Error::Size(s.kind)); }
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
    // Round each byte extent outwards, then sort and merge both adjacent
    // and overlapping page ranges. Never double-count shared pages.
    pub fn reservations(&self)->Result<Reservations,Error> {
        let empty=PageRange{start:0,end:0};
        let mut rounded=[empty;COUNT];
        let mut claims=0;
        for (i,r) in self.ranges.iter().enumerate() {
            let start=r.start & !(PAGE-1);
            let end=if r.end%PAGE==0 { r.end } else {
                (r.end & !(PAGE-1)).checked_add(PAGE).ok_or(Error::PageOverflow(r.kind))?
            };
            let pages=PageRange{start,end};
            claims+=pages.pages();
            rounded[i]=pages;
        }
        rounded.sort_unstable_by_key(|r|r.start);
        let mut merged=[empty;COUNT];
        let mut count=0usize;
        for r in rounded {
            if count!=0 && r.start<=merged[count-1].end {
                merged[count-1].end=merged[count-1].end.max(r.end);
            } else {
                merged[count]=r;
                count+=1;
            }
        }
        Ok(Reservations{ranges:merged,count,claims})
    }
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

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct PageRange { pub start:u64, pub end:u64 }
impl PageRange {
    pub fn pages(self)->u64 { (self.end-self.start)/PAGE }
}

#[derive(Debug,PartialEq,Eq)]
pub struct Reservations {
    ranges:[PageRange;COUNT], count:usize, claims:u64,
}
impl Reservations {
    pub fn ranges(&self)->&[PageRange] { &self.ranges[..self.count] }
    pub fn pages(&self)->u64 { self.ranges().iter().map(|r|r.pages()).sum() }
    // Count duplicate page claims, not necessarily distinct shared pages.
    pub fn duplicate_claims(&self)->u64 { self.claims-self.pages() }
    pub fn check_retained(&self,mut covered:impl FnMut(u64,u64)->bool)->Result<(),Error> {
        for r in self.ranges() {
            if !covered(r.start,r.end-r.start) { return Err(Error::ReservationNotRetained(r.start)); }
        }
        Ok(())
    }
    pub fn contains_page(&self,start:u64)->bool {
        start%PAGE==0 && self.ranges().iter().any(|r|r.start<=start && start<r.end)
    }
    pub fn check_free(&self,free:impl IntoIterator<Item=(u64,u64)>)->Result<(),Error> {
        for (start,end) in free {
            if start>=end || start%PAGE!=0 || end%PAGE!=0 { return Err(Error::InvalidFreeRange); }
            for r in self.ranges() {
                if r.start<end && start<r.end { return Err(Error::ReservedPage(start.max(r.start))); }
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
         Spec::new(Gdt,0x41000,40),Spec::new(Tss,0x41028,104),
         Spec::new(PageTables,0x50000,0x4000),Spec::new(Recovery,0x54000,0x1000),Spec::new(RecoveryStack,0x55000,0x10000)]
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
        s=specs();s[9].bytes=4095;
        assert_eq!(Layout::new(s),Err(Error::Size(Recovery)));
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
    fn reservations_merge_adjacent_and_shared_pages() {
        let mut s=specs();s.reverse();
        let l=Layout::new(s).unwrap();
        let r=l.reservations().unwrap();
        assert_eq!(r.ranges(), &[
            PageRange{start:0x10000,end:0x13000},
            PageRange{start:0x20000,end:0x24000},
            PageRange{start:0x30000,end:0x31000},
            PageRange{start:0x38000,end:0x39000},
            PageRange{start:0x40000,end:0x42000},
            PageRange{start:0x50000,end:0x65000},
        ]);
        assert_eq!(r.pages(),32);
        assert_eq!(r.duplicate_claims(),1);
        assert_eq!(r.pages()*PAGE-l.bytes(),7792);
    }
    #[test]
    fn reservations_round_outward_and_keep_exact_ends() {
        let mut s=specs();
        s[0]=Spec::new(Map,0x10008,0x1000);
        s[6]=Spec::new(Gdt,0x41ff8,40);
        s[7]=Spec::new(Tss,0x42020,104);
        let r=Layout::new(s).unwrap().reservations().unwrap();
        assert_eq!(r.ranges()[0],PageRange{start:0x10000,end:0x13000});
        assert_eq!(r.ranges()[4],PageRange{start:0x40000,end:0x43000});
        assert_eq!(r.pages(),33);
        assert_eq!(r.duplicate_claims(),1);
    }
    #[test]
    fn reservations_reject_rounding_overflow() {
        let mut s=specs();
        s[7]=Spec::new(Tss,u64::MAX-100,1);
        assert_eq!(Layout::new(s).unwrap().reservations(),Err(Error::PageOverflow(Tss)));
    }
    #[test]
    fn reservations_check_complete_page_extents() {
        let r=Layout::new(specs()).unwrap().reservations().unwrap();
        let mut calls=0;
        assert_eq!(r.check_retained(|_,_|{calls+=1;true}),Ok(()));
        assert_eq!(calls,6);
        assert_eq!(r.check_retained(|a,n|a!=0x10000 || n<=0x2000),
                   Err(Error::ReservationNotRetained(0x10000)));
        assert!(r.contains_page(0x12000));
        assert!(!r.contains_page(0x12001));
        assert!(!r.contains_page(0x13000));
        assert_eq!(r.check_free([(0x13000,0x20000),(0x24000,0x30000)]),Ok(()));
        assert_eq!(r.check_free([(0x12000,0x15000)]),Err(Error::ReservedPage(0x12000)));
        assert_eq!(r.check_free([(0x1f000,0x21000)]),Err(Error::ReservedPage(0x20000)));
        for p in [(0x1000,0x1000),(0x2000,0x1000),(1,0x1000),(0x1000,0x1001)] {
            assert_eq!(r.check_free([p]),Err(Error::InvalidFreeRange));
        }
    }
    #[test]
    fn free_plan_rejects_every_intersecting_page() {
        let l=Layout::new(specs()).unwrap();
        assert_eq!(l.check_free([(0x13000,0x20000),(0x24000,0x30000)]),Ok(()));
        assert_eq!(l.check_free([(0x12000,0x13000)]),Err(Error::FreeOverlap(Entry)));
        assert_eq!(l.check_free([(0x23000,0x25000)]),Err(Error::FreeOverlap(Stack)));
        assert_eq!(l.check_free([(0x41000,0x42000)]),Err(Error::FreeOverlap(Gdt)));
        assert_eq!(l.check_free([(0x53000,0x54000)]),Err(Error::FreeOverlap(PageTables)));
        assert_eq!(l.check_free([(0x54000,0x55000)]),Err(Error::FreeOverlap(Recovery)));
        assert_eq!(l.check_free([(0x64000,0x65000)]),Err(Error::FreeOverlap(RecoveryStack)));
        for p in [(0x1000,0x1000),(0x2000,0x1000),(1,0x1000),(0x1000,0x1001)] {
            assert_eq!(l.check_free([p]),Err(Error::InvalidFreeRange));
        }
    }
}

