//! Inspect active AMD64 mappings without editing them.
const MASK: u64 = 0x000f_ffff_ffff_f000;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Mapping {
    pub physical:u64, pub size:u64,
    pub writable:bool, pub user:bool, pub nx:bool,
}

pub fn translate(cr3: u64, la57: bool, va: u64,
                 read: impl FnMut(u64) -> Option<u64>) -> Option<(u64, u64)> {
    translate_flags(cr3,la57,va,read).map(|m|(m.physical,m.size))
}

// Read the leaf's PAT selector without interpreting the effective
// memory type (which also depends on MTRRs and cache controls).
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Detail {pub mapping:Mapping,pub selector:u8}

pub fn translate_flags(cr3:u64,la57:bool,va:u64,
                       read:impl FnMut(u64)->Option<u64>)->Option<Mapping> {
    translate_detail(cr3,la57,va,read).map(|d|d.mapping)
}

pub fn translate_detail(cr3:u64,la57:bool,va:u64,
                       mut read:impl FnMut(u64)->Option<u64>)->Option<Detail> {
    let levels = if la57 { 5 } else { 4 };
    let extend = 64 - (12 + 9 * levels);
    if (((va << extend) as i64) >> extend) as u64 != va {
        return None;
    }
    let mut table = cr3 & MASK;
    let (mut writable,mut user,mut nx)=(true,true,false);
    for level in (1..=levels).rev() {
        let shift = 12 + 9 * (level - 1);
        let entry = read(table + ((va >> shift) & 511) * 8)?;
        if entry & 1 == 0 { return None; }
        // Every traversed level constrains access, including huge leaves.
        writable &= entry & 2 != 0;
        user &= entry & 4 != 0;
        nx |= entry & (1u64<<63) != 0;
        table = entry & MASK;
        if level == 1 || entry & 128 != 0 {
            if level > 3 { return None; }
            let size = 1u64 << shift;
            // Large pages use bit 12 for PAT, not the physical address.
            if table & (size - 1) & !0x1000 != 0 { return None; }
            let pat=if level==1{(entry>>7)&1}else{(entry>>12)&1};
            let selector=(((entry>>3)&3)|(pat<<2)) as u8;
            return Some(Detail{mapping:Mapping{physical:(table & !(size-1))|(va&(size-1)),size,writable,user,nx},selector});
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

// Census of every present branch reachable from the inherited CR3 root.
// The bounded recursion descends by level; same-level shared tables are
// scanned once. Cross-level reuse (including recursive mappings) is not
// supported by this conservative early-boot validator.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum HierarchyError {
    Table(TableError),
    Unreadable(u64),
    InvalidEntry { table:u64, index:u16, level:u8 },
    LevelReuse { frame:u64, old:u8, new:u8 },
    MissingImageFrame(u64),
    NoExtraFrame,
}
impl From<TableError> for HierarchyError {
    fn from(e:TableError)->Self { Self::Table(e) }
}

#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub struct HierarchyStats {
    pub slots:u64,
    pub absent:u64,
    pub links:u64,
    pub shared:u64,
    pub leaf4k:u64,
    pub leaf2m:u64,
    pub leaf1g:u64,
}
// Full firmware maps can cover much more virtual RAM than is installed.
// Keep the larger inventory independent of the 256-frame image inventory;
// the production instance lives in static image storage, not the BSP stack.
pub const HIERARCHY_CAPACITY: usize = 8192;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct HierarchyNode { pub base:u64, pub kind:u32, pub level:u8 }

pub struct Hierarchy {
    nodes:[HierarchyNode;HIERARCHY_CAPACITY],
    count:usize,
    pub stats:HierarchyStats,
}
impl Hierarchy {
    pub const fn new()->Self {
        Self{nodes:[HierarchyNode{base:0,kind:0,level:0};HIERARCHY_CAPACITY],count:0,
             stats:HierarchyStats{slots:0,absent:0,links:0,shared:0,leaf4k:0,leaf2m:0,leaf1g:0}}
    }
    pub fn frames(&self)->&[HierarchyNode] { &self.nodes[..self.count] }
    pub fn contains(&self,base:u64)->bool { self.frames().binary_search_by_key(&base,|n|n.base).is_ok() }
    pub fn level(&self,base:u64)->Option<u8> {
        self.frames().binary_search_by_key(&base,|n|n.base).ok().map(|i|self.nodes[i].level)
    }
    pub fn check_free(&self,free:impl IntoIterator<Item=(u64,u64)>)->Result<(),TableError> {
        for (start,end) in free {
            if start>=end || start%PAGE!=0 || end%PAGE!=0 { return Err(TableError::InvalidFreeRange); }
            let i=self.frames().partition_point(|n|n.base<start);
            if let Some(n)=self.frames().get(i) {
                if n.base<end { return Err(TableError::FreeOverlap(n.base)); }
            }
        }
        Ok(())
    }
    fn visit(&mut self,base:u64,level:u8,owned:&mut impl FnMut(u64)->Result<u32,TableError>,
             read:&mut impl FnMut(u64)->Option<u64>)->Result<(),HierarchyError> {
        table_base(base)?;
        let index=match self.frames().binary_search_by_key(&base,|n|n.base) {
            Ok(i)=>{
                let old=self.nodes[i].level;
                if old!=level { return Err(HierarchyError::LevelReuse{frame:base,old,new:level}); }
                self.stats.shared+=1;
                return Ok(());
            },
            Err(i)=>i,
        };
        if self.count==HIERARCHY_CAPACITY { return Err(TableError::Capacity.into()); }
        let kind=owned(base)?;
        if !(1..=6).contains(&kind) { return Err(TableError::Unowned{frame:base,kind}.into()); }
        self.nodes.copy_within(index..self.count,index+1);
        self.nodes[index]=HierarchyNode{base,kind,level};
        self.count+=1;
        for index in 0..512u16 {
            let addr=base+u64::from(index)*8;
            let entry=read(addr).ok_or(HierarchyError::Unreadable(addr))?;
            self.stats.slots+=1;
            if entry&1==0 { self.stats.absent+=1; continue; }
            // PT bit 7 is PAT, not a huge-page marker.
            if level==1 { self.stats.leaf4k+=1; continue; }
            if entry&128!=0 {
                let size=1u64<<(12+9*(level-1));
                if level>3 || (entry&MASK)&(size-1)&!0x1000!=0 {
                    return Err(HierarchyError::InvalidEntry{table:base,index,level});
                }
                if level==2 { self.stats.leaf2m+=1; } else { self.stats.leaf1g+=1; }
                continue;
            }
            self.stats.links+=1;
            self.visit(entry&MASK,level-1,owned,read)?;
        }
        Ok(())
    }
    pub fn scan(&mut self,cr3:u64,la57:bool,mut owned:impl FnMut(u64)->Result<u32,TableError>,
                mut read:impl FnMut(u64)->Option<u64>)->Result<(),HierarchyError> {
        self.count=0;
        self.stats=HierarchyStats::default();
        self.visit(root_frame(cr3),if la57 {5} else {4},&mut owned,&mut read)
    }
}

#[cfg(test)]
fn scan_hierarchy(cr3:u64,la57:bool,owned:impl FnMut(u64)->Result<u32,TableError>,
                  read:impl FnMut(u64)->Option<u64>)->Result<Hierarchy,HierarchyError> {
    let mut h=Hierarchy::new();
    h.scan(cr3,la57,owned,read)?;
    Ok(h)
}

#[test]
fn hierarchy_scans_shared_branches_and_counts_leaf_entries() {
    // Two PML4 slots share one PDPT; PDPT has a 1 GiB leaf and one
    // branch to a PD with a 2 MiB leaf and one PT with a PAT-marked PTE.
    let mut reads=0;
    let h=scan_hierarchy(0x1007,false,|_|Ok(4),|a|{
        reads+=1;
        Some(match a { 0x1000|0x1008=>0x2001,0x2000=>0x81,0x2008=>0x3001,
            0x3000=>0x81,0x3008=>0x4001,0x4000=>0x900081,
            _=>0 })
    }).ok().unwrap();
    assert_eq!(h.frames().len(),4);
    assert_eq!(reads,2048);
    assert_eq!(h.stats,HierarchyStats{slots:2048,absent:2041,links:4,shared:1,leaf4k:1,leaf2m:1,leaf1g:1});
    for (a,l) in [(0x1000,4),(0x2000,3),(0x3000,2),(0x4000,1)] { assert_eq!(h.level(a),Some(l)); }
    assert!(!h.contains(0x900000));
    assert_eq!(h.check_free([(0x4000,0x5000)]),Err(TableError::FreeOverlap(0x4000)));
}

#[test]
fn hierarchy_handles_five_levels_and_rejects_recursive_reuse() {
    let h=scan_hierarchy(0x1000,true,|_|Ok(4),|a|Some(match a {
        0x1000=>0x2001,0x2000=>0x3001,0x3000=>0x4001,0x4000=>0x5001,0x5000=>0x9001,_=>0
    })).ok().unwrap();
    assert_eq!(h.frames().len(),5);
    assert_eq!(h.level(0x1000),Some(5));
    assert_eq!(h.stats.leaf4k,1);
    let e=scan_hierarchy(0x1000,false,|_|Ok(4),|a|Some(if a==0x1000 {0x1001} else {0})).err();
    assert_eq!(e,Some(HierarchyError::LevelReuse{frame:0x1000,old:4,new:3}));
}

#[test]
fn hierarchy_rejects_malformed_entries_and_unowned_before_read() {
    for (entry,level) in [(0x81,4),(0x2001,3)] {
        let res=scan_hierarchy(0x1000,false,|_|Ok(4),|a|Some(match a {
            0x1000=>entry,0x2000=>0x2081,_=>0
        })).err();
        assert_eq!(res,Some(HierarchyError::InvalidEntry{table:if level==4 {0x1000} else {0x2000},index:0,level}));
    }
    let err=scan_hierarchy(0x1000,false,|a|Err(TableError::Unowned{frame:a,kind:7}),|_|panic!("unowned read")).err();
    assert_eq!(err,Some(HierarchyError::Table(TableError::Unowned{frame:0x1000,kind:7})));
    assert_eq!(scan_hierarchy(0x1000,false,|_|Ok(4),|_|None).err(),Some(HierarchyError::Unreadable(0x1000)));
}

#[test]
fn hierarchy_fails_closed_at_capacity() {
    // Pre-fill the fixed registry, then verify the next distinct frame
    // fails before any ownership lookup or entry read. Existing nodes
    // may still be shared without increasing the count.
    let mut h=Hierarchy::new();
    for i in 0..HIERARCHY_CAPACITY {
        h.nodes[i]=HierarchyNode{base:(i as u64+1)*PAGE,kind:4,level:2};
    }
    h.count=HIERARCHY_CAPACITY;
    assert_eq!(h.visit(PAGE,2,&mut |_|panic!("shared ownership"),&mut |_|panic!("shared read")),Ok(()));
    assert_eq!(h.visit((HIERARCHY_CAPACITY as u64+1)*PAGE,2,&mut |_|panic!("capacity ownership"),
        &mut |_|panic!("capacity read")),Err(HierarchyError::Table(TableError::Capacity)));
    assert_eq!(h.frames().len(),HIERARCHY_CAPACITY);
    assert_eq!(h.stats.shared,1);
}

// Audit ordinary paging access in the current CPL0 context. Protection
// keys are not modeled: reject an enabled PKE/PKS rather than infer access.
#[derive(Clone,Copy,Debug)]
pub struct Controls { pub wp:bool,pub nxe:bool,pub smep:bool,pub smap:bool,pub ac:bool,pub pke:bool,pub pks:bool }
impl Controls {
    pub fn from_registers(cr0:u64,cr4:u64,efer:u64,rflags:u64)->Self {
        Self{wp:cr0&(1<<16)!=0,nxe:efer&(1<<11)!=0,smep:cr4&(1<<20)!=0,
            smap:cr4&(1<<21)!=0,ac:rflags&(1<<18)!=0,pke:cr4&(1<<22)!=0,pks:cr4&(1<<24)!=0}
    }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum PermissionError {
    Range, UnsupportedKeys, Unmapped(u64), Alias(u64), InvalidLeaf(u64),
    NxWithoutNxe(u64), RequiredRead(u64), RequiredWrite(u64), RequiredExecute(u64),
}
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub struct PermissionStats {
    pub pages:u64,pub pte_write:u64,pub user:u64,pub executable:u64,pub wx:u64,
    pub supervisor_read:u64,pub supervisor_write:u64,pub supervisor_exec:u64,
    pub user_write:u64,pub user_exec:u64,pub code_pages:u64,pub data_pages:u64,
}
#[derive(Clone,Copy,Debug,Default)]
pub struct Required { pub execute:bool,pub write:bool }

pub fn audit_permissions(start:u64,end:u64,c:Controls,
    mut lookup:impl FnMut(u64)->Option<Mapping>,
    mut required:impl FnMut(u64)->Required)->Result<PermissionStats,PermissionError> {
    use PermissionError::*;
    if start==0 || start>=end || start%4096!=0 || end%4096!=0 {return Err(Range);}
    if c.pke||c.pks {return Err(UnsupportedKeys);}
    let mut s=PermissionStats::default();
    for va in (start..end).step_by(4096) {
        let m=lookup(va).ok_or(Unmapped(va))?;
        if m.physical!=va{return Err(Alias(va));}
        if !matches!(m.size,4096|0x20_0000|0x4000_0000){return Err(InvalidLeaf(va));}
        if m.nx&&!c.nxe{return Err(NxWithoutNxe(va));}
        let exec=!m.nx;
        let sr=!m.user||!c.smap||c.ac;
        let sw=sr&&(m.writable||!c.wp);
        let sx=exec&&(!m.user||!c.smep);
        let r=required(va);
        if r.execute&&!sx{return Err(RequiredExecute(va));}
        if r.write&&!sr{return Err(RequiredRead(va));}
        if r.write&&!sw{return Err(RequiredWrite(va));}
        s.pages+=1;s.pte_write+=m.writable as u64;s.user+=m.user as u64;
        s.executable+=exec as u64;s.wx+=(m.writable&&exec) as u64;
        s.supervisor_read+=sr as u64;s.supervisor_write+=sw as u64;s.supervisor_exec+=sx as u64;
        s.user_write+=(m.user&&m.writable) as u64;s.user_exec+=(m.user&&exec) as u64;
        s.code_pages+=r.execute as u64;s.data_pages+=r.write as u64;
    }
    Ok(s)
}

#[test]
fn permissions_accumulate_across_levels_and_large_leaves() {
    for five in [false,true] {
        let count=if five{5}else{4};
        for restricted in 0..count {
            let mut i=0;
            let m=translate_flags(0x1000,five,0,|_|{
                let bits=if i==restricted {1|(1u64<<63)}else{7};
                i+=1;Some((i as u64+1)*4096|bits)
            }).unwrap();
            assert!(!m.writable&&!m.user&&m.nx);
            assert_eq!(i,count);
        }
    }
    for (path,size) in [(vec![0x2007,0x3005,0x20_0087],0x20_0000),
                        (vec![0x2003,0x4000_0087|(1u64<<63)],0x4000_0000)] {
        let mut path=path.into_iter();
        let m=translate_flags(4096,false,0,|_|path.next()).unwrap();
        assert_eq!(m.size,size);
        if size==0x20_0000 {assert!(!m.writable&&m.user&&!m.nx);}
        else {assert!(m.writable&&!m.user&&m.nx);}
    }
}

#[test]
fn permission_controls_and_required_roles() {
    let c=Controls::from_registers(1<<16,(1<<20)|(1<<21),1<<11,0);
    let req=Required{execute:true,write:true};
    let map=|va|Mapping{physical:va,size:4096,writable:true,user:false,nx:false};
    let m=audit_permissions(4096,8192,c,|v|Some(map(v)),|_|req).unwrap();
    assert_eq!((m.pages,m.wx,m.supervisor_write,m.supervisor_exec,m.user_exec),(1,1,1,1,0));
    let user=|v|Some(Mapping{user:true,..map(v)});
    assert_eq!(audit_permissions(4096,8192,c,user,|_|req),Err(PermissionError::RequiredExecute(4096)));
    assert_eq!(audit_permissions(4096,8192,c,user,|_|Required{write:true,execute:false}),Err(PermissionError::RequiredRead(4096)));
    let m=audit_permissions(4096,8192,Controls{smep:false,ac:true,..c},user,|_|req).unwrap();
    assert_eq!((m.supervisor_read,m.user_write,m.user_exec),(1,1,1));
    let ro=|v|Some(Mapping{writable:false,..map(v)});
    assert_eq!(audit_permissions(4096,8192,c,ro,|_|req),Err(PermissionError::RequiredWrite(4096)));
    assert_eq!(audit_permissions(4096,8192,Controls{wp:false,..c},ro,|_|req).unwrap().supervisor_write,1);
    let nx=|v|Some(Mapping{nx:true,..map(v)});
    assert_eq!(audit_permissions(4096,8192,c,nx,|_|req),Err(PermissionError::RequiredExecute(4096)));
    assert_eq!(audit_permissions(4096,8192,Controls{nxe:false,..c},nx,|_|Required::default()),Err(PermissionError::NxWithoutNxe(4096)));
    assert_eq!(audit_permissions(4096,8192,Controls{pke:true,..c},|_|panic!(),|_|req),Err(PermissionError::UnsupportedKeys));
}

#[test]
fn permission_audit_visits_every_subpage_and_stops_before_success() {
    let c=Controls::from_registers(1<<16,0,1<<11,0);
    let mut next=4096;
    let s=audit_permissions(4096,16384,c,|va|{
        assert_eq!(va,next);next+=4096;
        Some(Mapping{physical:va,size:0x20_0000,writable:va!=8192,user:false,nx:va==12288})
    },|_|Required::default()).unwrap();
    assert_eq!((s.pages,s.pte_write,s.executable,s.wx,next),(3,2,2,1,16384));
    assert_eq!(audit_permissions(4096,16384,c,|va|(va!=12288).then_some(Mapping{physical:va,size:4096,writable:true,user:false,nx:false}),|_|Required::default()),Err(PermissionError::Unmapped(12288)));
}


#[test]
fn leaf_cache_index_for_all_leaf_sizes_and_levels() {
    for five in [false,true] {
        for (leaf_level,pa) in [(1,0x9000u64),(2,0x20_0000),(3,0x4000_0000)] {
            let depth=if five{5}else{4};
            for selector in 0u64..8 {
                let mut level=depth;
                let d=translate_detail(4096,five,0x123,|_|{
                    let entry=if level==leaf_level {
                        pa|1|((selector&3)<<3)|((selector>>2)<<(if leaf_level==1{7}else{12}))|(if leaf_level==1{0}else{128})
                    } else {0x2000|1|24}; // parent PWT/PCD are NOT leaf selectors
                    level-=1;Some(entry)
                }).unwrap();
                assert_eq!(d.selector,selector as u8);
                assert_eq!(d.mapping.physical,pa+0x123);
                assert_eq!(d.mapping.size,1u64<<(12+9*(leaf_level-1)));
            }
        }
    }
}
