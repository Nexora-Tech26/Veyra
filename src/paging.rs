//! Inspect active AMD64 mappings without editing them.
const MASK: u64 = 0x000f_ffff_ffff_f000;

pub fn translate(cr3: u64, la57: bool, va: u64,
                 mut read: impl FnMut(u64) -> Option<u64>) -> Option<(u64, u64)> {
    let levels = if la57 { 5 } else { 4 };
    let extend = 64 - (12 + 9 * levels);
    if (((va << extend) as i64) >> extend) as u64 != va {
        return None;
    }
    let mut table = cr3 & MASK;
    for level in (1..=levels).rev() {
        let shift = 12 + 9 * (level - 1);
        let entry = read(table + ((va >> shift) & 511) * 8)?;
        if entry & 1 == 0 { return None; }
        table = entry & MASK;
        if level == 1 || entry & 128 != 0 {
            if level > 3 { return None; }
            let size = 1u64 << shift;
            // Large pages use bit 12 for PAT, not the physical address.
            if table & (size - 1) & !0x1000 != 0 { return None; }
            return Some(((table & !(size - 1)) | (va & (size - 1)), size));
        }
    }
    None
}

#[test]
fn indexed_walk() {
    let va = (1u64 << 39) | (2 << 30) | (3 << 21) | (4 << 12) | 123;
    for five in [false, true] {
        let root = if five { 0x5007 } else { 0x1007 };
        assert_eq!(translate(root, five, va, |p| match p {
            0x5000 => Some(0x1001),
            0x1008 => Some(0x2001),
            0x2010 => Some(0x3001),
            0x3018 => Some(0x4001),
            0x4020 => Some(0x8000_0000_0000_9081),
            _ => None,
        }), Some((0x907b, 4096)));
    }
}

#[test]
fn huge_pages_and_errors() {
    for size in [1u64 << 21, 1 << 30] {
        let mut path = [0x2001, 0x3001, size | 0x1081].into_iter();
        if size == 1 << 30 { path.next(); }
        assert_eq!(translate(4096, false, 12345, |_| path.next()), Some((size+12345, size)));
    }
    assert_eq!(translate(4096, false, 0, |_| Some(0)), None);
    assert_eq!(translate(4096, false, 0, |_| Some(129)), None);
    assert_eq!(translate(4096, false, 1 << 47, |_| panic!()), None);
}

// Counts 4 KiB subpages inspected, classified by the leaf size found in
// the inherited translation. A 2 MiB leaf is not counted as 512 leaves.
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub struct Coverage {
    pub leaf4k: u64,
    pub leaf2m: u64,
    pub leaf1g: u64,
}
impl Coverage {
    pub fn pages(self)->u64 { self.leaf4k+self.leaf2m+self.leaf1g }
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum IdentityError {
    Range,
    Unmapped(u64),
    Alias { va:u64, pa:u64 },
    InvalidLeaf { va:u64, size:u64 },
}

// Verify every aligned 4 KiB subpage, not just the first address or the
// enclosing large page. The caller supplies translations; the production
// caller walks CR3 for each one. No mapped bytes are read/written here.
pub fn identity_range(start:u64,end:u64,mut lookup:impl FnMut(u64)->Option<(u64,u64)>)
    ->Result<Coverage,IdentityError> {
    if start==0 || start>=end || start%4096!=0 || end%4096!=0 {
        return Err(IdentityError::Range);
    }
    let mut result=Coverage::default();
    for va in (start..end).step_by(4096) {
        let (pa,size)=lookup(va).ok_or(IdentityError::Unmapped(va))?;
        if pa!=va { return Err(IdentityError::Alias{va,pa}); }
        match size {
            4096 => result.leaf4k+=1,
            0x20_0000 => result.leaf2m+=1,
            0x4000_0000 => result.leaf1g+=1,
            _ => return Err(IdentityError::InvalidLeaf{va,size}),
        }
    }
    Ok(result)
}

#[test]
fn identity_range_visits_every_subpage_and_counts_leaf_sizes() {
    let mut next=0x1000;
    let r=identity_range(0x1000,0x5000,|va|{
        assert_eq!(va,next);next+=4096;
        Some((va,match va { 0x1000|0x2000=>4096,0x3000=>0x20_0000,_=>0x4000_0000 }))
    }).unwrap();
    assert_eq!(next,0x5000);
    assert_eq!(r,Coverage{leaf4k:2,leaf2m:1,leaf1g:1});
    assert_eq!(r.pages(),4);
}

#[test]
fn identity_range_rejects_late_failure_and_invalid_inputs() {
    for (a,b) in [(0,4096),(4096,4096),(8192,4096),(4097,8192),(4096,8193)] {
        assert_eq!(identity_range(a,b,|_|panic!("invalid range read")),Err(IdentityError::Range));
    }
    assert_eq!(identity_range(0x1000,0x4000,|va|(va!=0x3000).then_some((va,4096))),
        Err(IdentityError::Unmapped(0x3000)));
    assert_eq!(identity_range(0x1000,0x4000,|va|Some((if va==0x3000 {0x4000} else {va},4096))),
        Err(IdentityError::Alias{va:0x3000,pa:0x4000}));
    assert_eq!(identity_range(0x1000,0x2000,|va|Some((va,8192))),
        Err(IdentityError::InvalidLeaf{va:0x1000,size:8192}));
}

#[test]
fn identity_range_walks_real_synthetic_tables_across_large_leaf_boundary() {
    // At 2 MiB, the first identity leaf ends. The next 4 KiB leaf is in
    // a separate final table. Verify both via the actual walker.
    let read=|addr|match addr {
        0x1000=>Some(0x2001),0x2000=>Some(0x3001),
        0x3000=>Some(0x81),0x3008=>Some(0x4001),
        0x4000=>Some(0x20_0001),0x4008=>Some(0x20_1001),
        _=>None,
    };
    let r=identity_range(0x1f_f000,0x20_2000,|va|translate(0x1000,false,va,read)).unwrap();
    assert_eq!(r,Coverage{leaf4k:2,leaf2m:1,leaf1g:0});
    assert_eq!(identity_range(0x1f_f000,0x20_3000,|va|translate(0x1000,false,va,read)),
        Err(IdentityError::Unmapped(0x20_2000)));
}

// Physical pages containing entries actually traversed while inspecting
// the image. This is deliberately not yet a census of all active branches.
pub const TABLE_CAPACITY: usize = 256;
const PAGE: u64 = 4096;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum TableError {
    Address(u64),
    Layout,
    Missing(u64),
    Unowned { frame:u64, kind:u32 },
    DuplicateType(u64),
    Capacity,
    InvalidFreeRange,
    FreeOverlap(u64),
    InImage(u64),
}

fn table_base(addr:u64)->Result<u64,TableError> {
    // The existing direct access assumption is restricted to the low
    // canonical half, even with five-level paging active.
    if addr<PAGE || addr>=1u64<<47 || addr%8!=0 { return Err(TableError::Address(addr)); }
    Ok(addr&!(PAGE-1))
}

pub fn root_frame(cr3:u64)->u64 { cr3&MASK }

// Use the validated firmware map to require the *entire* table frame to
// be RAM owned by the loader, boot services or runtime services (1..=6).
// Conventional (7) is not accepted even if attributes exclude allocation.
pub fn table_frame_kind(map:&[u8],stride:usize,addr:u64)->Result<u32,TableError> {
    let frame=table_base(addr)?;
    if stride<40 || stride%8!=0 || map.is_empty() || map.len()%stride!=0 {
        return Err(TableError::Layout);
    }
    for d in map.chunks_exact(stride) {
        let start=u64::from_le_bytes(d[8..16].try_into().unwrap());
        let pages=u64::from_le_bytes(d[24..32].try_into().unwrap());
        let end=pages.checked_mul(PAGE).and_then(|n|start.checked_add(n)).ok_or(TableError::Layout)?;
        if pages==0 || start%PAGE!=0 { return Err(TableError::Layout); }
        if start<=frame && frame+PAGE<=end {
            let kind=u32::from_le_bytes(d[..4].try_into().unwrap());
            if !(1..=6).contains(&kind) { return Err(TableError::Unowned{frame,kind}); }
            return Ok(kind);
        }
    }
    Err(TableError::Missing(frame))
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct TableFrame { pub base:u64, pub kind:u32 }

pub struct TableFrames {
    frames:[TableFrame;TABLE_CAPACITY],
    count:usize,
    reads:u64,
}
impl TableFrames {
    pub fn new()->Self {
        Self{frames:[TableFrame{base:0,kind:0};TABLE_CAPACITY],count:0,reads:0}
    }
    pub fn frames(&self)->&[TableFrame] { &self.frames[..self.count] }
    pub fn reads(&self)->u64 { self.reads }
    pub fn contains(&self,base:u64)->bool {
        self.frames().binary_search_by_key(&base,|f|f.base).is_ok()
    }
    // One observation per actual entry read; repeated reads of the same
    // physical page never increase the unique-frame count.
    pub fn observe(&mut self,addr:u64,kind:u32)->Result<(),TableError> {
        let base=table_base(addr)?;
        if !(1..=6).contains(&kind) { return Err(TableError::Unowned{frame:base,kind}); }
        match self.frames().binary_search_by_key(&base,|f|f.base) {
            Ok(i) if self.frames[i].kind!=kind => return Err(TableError::DuplicateType(base)),
            Ok(_) => {},
            Err(i) => {
                if self.count==TABLE_CAPACITY { return Err(TableError::Capacity); }
                self.frames.copy_within(i..self.count,i+1);
                self.frames[i]=TableFrame{base,kind};
                self.count+=1;
            }
        }
        // Every possible 4/5-level image walk stays well inside u64.
        self.reads+=1;
        Ok(())
    }
    pub fn check_free(&self,free:impl IntoIterator<Item=(u64,u64)>)->Result<(),TableError> {
        for (start,end) in free {
            if start>=end || start%PAGE!=0 || end%PAGE!=0 { return Err(TableError::InvalidFreeRange); }
            for f in self.frames() {
                if start<=f.base && f.base<end { return Err(TableError::FreeOverlap(f.base)); }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
fn descriptor(kind:u32,start:u64,pages:u64)->[u8;48] {
    let mut d=[0;48];
    d[..4].copy_from_slice(&kind.to_le_bytes());
    d[8..16].copy_from_slice(&start.to_le_bytes());
    d[24..32].copy_from_slice(&pages.to_le_bytes());
    d
}

#[test]
fn table_frame_requires_complete_owned_ram() {
    for kind in 1..=6 {
        let d=descriptor(kind,0x1000,1);
        assert_eq!(table_frame_kind(&d,48,0x1ff8),Ok(kind));
        assert_eq!(table_frame_kind(&d,48,0x2000),Err(TableError::Missing(0x2000)));
    }
    for kind in [0,7,8,9,10,11,12] {
        assert_eq!(table_frame_kind(&descriptor(kind,0x1000,1),48,0x1000),
            Err(TableError::Unowned{frame:0x1000,kind}));
    }
    assert_eq!(table_frame_kind(&descriptor(4,0x1800,1),48,0x1800),Err(TableError::Layout));
    assert_eq!(table_frame_kind(&descriptor(4,0x1000,0),48,0x1000),Err(TableError::Layout));
    assert_eq!(table_frame_kind(&descriptor(4,u64::MAX-4095,2),48,0x1000),Err(TableError::Layout));
    assert_eq!(table_frame_kind(&[0;48],0,0x1000),Err(TableError::Layout));
    for addr in [0,0x1001,1u64<<47] {
        assert_eq!(table_frame_kind(&descriptor(4,0x1000,1),48,addr),Err(TableError::Address(addr)));
    }
}

#[test]
fn table_inventory_sorted_unique_and_conflict_rejected() {
    let mut t=TableFrames::new();
    for (a,k) in [(0x3008,4),(0x1000,2),(0x2000,4),(0x3ff8,4)] {
        t.observe(a,k).unwrap();
    }
    assert_eq!(t.frames(),&[TableFrame{base:0x1000,kind:2},TableFrame{base:0x2000,kind:4},TableFrame{base:0x3000,kind:4}]);
    assert_eq!(t.reads(),4);
    assert!(t.contains(0x2000) && !t.contains(0x2008));
    assert_eq!(t.observe(0x3000,3),Err(TableError::DuplicateType(0x3000)));
    assert_eq!(t.observe(0x4000,7),Err(TableError::Unowned{frame:0x4000,kind:7}));
    assert_eq!(t.reads(),4);
    assert_eq!(t.check_free([(0x4000,0x5000)]),Ok(()));
    assert_eq!(t.check_free([(0x3000,0x4000)]),Err(TableError::FreeOverlap(0x3000)));
    assert_eq!(t.check_free([(0x4001,0x5000)]),Err(TableError::InvalidFreeRange));
}

#[test]
fn table_inventory_capacity_fails_closed() {
    let mut t=TableFrames::new();
    for i in 1..=TABLE_CAPACITY { t.observe(i as u64*PAGE,4).unwrap(); }
    assert_eq!(t.observe(PAGE+8,4),Ok(()));
    assert_eq!(t.observe((TABLE_CAPACITY as u64+1)*PAGE,4),Err(TableError::Capacity));
    assert_eq!(t.frames().len(),TABLE_CAPACITY);
    assert_eq!(t.reads(),TABLE_CAPACITY as u64+1);
}

#[test]
fn table_inventory_records_real_walks_not_leaf_targets() {
    let mut t=TableFrames::new();
    let map=descriptor(4,0x1000,4);
    let r=identity_range(0x10000,0x12000,|va|translate(0x1007,false,va,|addr|{
        t.observe(addr,table_frame_kind(&map,48,addr).unwrap()).unwrap();
        match addr {0x1000=>Some(0x2001),0x2000=>Some(0x3001),0x3000=>Some(0x4001),
            0x4080=>Some(0x10001),0x4088=>Some(0x11001),_=>None}
    })).unwrap();
    assert_eq!(r.leaf4k,2);
    assert_eq!(t.reads(),8);
    assert_eq!(t.frames().len(),4);
    assert_eq!(root_frame(0x1007),0x1000);
    assert!(t.contains(root_frame(0x1007)));
    assert!(!t.contains(0x10000));
}
