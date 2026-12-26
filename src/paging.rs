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
