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
