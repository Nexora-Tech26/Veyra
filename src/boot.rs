//! Internal handoff between the UEFI entry point and the kernel in one image.
pub const CAPACITY: usize = 128 * 1024;
pub const VERSION: u32 = 1;
pub struct BootInfo<'a, F> {
    pub version: u32,
    pub framebuffer: Option<F>,
    pub map: &'a [u8],
    pub stride: usize,
    pub descriptor_version: u32,
}

#[derive(Debug, PartialEq)]
pub enum Error {
    Protocol,
    Layout,
    Range,
    Overlap,
}

pub struct MemorySummary {
    pub entries: usize,
    pub free_pages: u64,
}

fn range(d: &[u8]) -> Result<core::ops::Range<u64>, Error> {
    // EFI_MEMORY_DESCRIPTOR v1: PhysicalStart at 8, NumberOfPages at 24.
    let start = u64::from_le_bytes(d[8..16].try_into().unwrap());
    let pages = u64::from_le_bytes(d[24..32].try_into().unwrap());
    if start % 4096 != 0 || pages == 0 {
        return Err(Error::Range);
    }
    let end = pages
        .checked_mul(4096)
        .and_then(|n| start.checked_add(n))
        .ok_or(Error::Range)?;
    Ok(start..end)
}

impl<F> BootInfo<'_, F> {
    pub fn validate(&self) -> Result<MemorySummary, Error> {
        if self.version != VERSION || self.descriptor_version != 1 {
            return Err(Error::Protocol);
        }
        let data = self.map;
        let step = self.stride;
        if data.is_empty()
            || data.len() > CAPACITY
            || step < 40
            || step % 8 != 0
            || data.len() % step != 0
        {
            return Err(Error::Layout);
        }
        let mut free_pages = 0;
        // Firmware may return unsorted descriptors. Avoid heap allocation.
        for (i, d) in data.chunks_exact(step).enumerate() {
            let r = range(d)?;
            for prev in data[..i * step].chunks_exact(step) {
                let p = range(prev)?;
                if p.start < r.end && r.start < p.end {
                    return Err(Error::Overlap);
                }
            }
            if d[..4] == 7u32.to_le_bytes() {
                free_pages += (r.end - r.start) / 4096;
            }
        }
        Ok(MemorySummary {
            entries: data.len() / step,
            free_pages,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn info(map: &[u8]) -> BootInfo<'_, ()> {
        BootInfo {
            version: VERSION,
            framebuffer: None,
            map,
            stride: 48,
            descriptor_version: 1,
        }
    }
    fn entry(kind: u32, start: u64, pages: u64) -> [u8; 48] {
        let mut d = [0; 48];
        d[..4].copy_from_slice(&kind.to_le_bytes());
        d[8..16].copy_from_slice(&start.to_le_bytes());
        d[24..32].copy_from_slice(&pages.to_le_bytes());
        d
    }
    #[test]
    fn unsorted_adjacent_and_reserved() {
        let data = [entry(7, 8192, 4), entry(0, 0, 2)].concat();
        let m = info(&data).validate().unwrap();
        assert_eq!((m.entries, m.free_pages), (2, 4));
    }
    #[test]
    fn rejects_layout() {
        for len in [0, 39, 47, 49, CAPACITY + 1] {
            assert_eq!(info(&vec![0; len]).validate().err(), Some(Error::Layout))
        }
        for stride in [0, 32, 41] {
            let mut b = info(&[0; 48]);
            b.stride = stride;
            assert_eq!(b.validate().err(), Some(Error::Layout))
        }
    }
    #[test]
    fn rejects_versions() {
        let mut b = info(&[0; 48]);
        b.version = 2;
        assert_eq!(b.validate().err(), Some(Error::Protocol));
        b.version = 1;
        b.descriptor_version = 0;
        assert_eq!(b.validate().err(), Some(Error::Protocol));
    }
    #[test]
    fn rejects_ranges() {
        for d in [
            entry(7, 0, 0),
            entry(7, 1, 1),
            entry(7, 0, u64::MAX),
            entry(7, u64::MAX - 4095, 1),
        ] {
            assert_eq!(info(&d).validate().err(), Some(Error::Range))
        }
    }
    #[test]
    fn rejects_overlap() {
        let data = [entry(7, 4096, 2), entry(0, 0, 2)].concat();
        assert_eq!(info(&data).validate().err(), Some(Error::Overlap));
    }
}
