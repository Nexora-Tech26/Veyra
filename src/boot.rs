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
    TooFragmented,
}

// End addresses are exclusive. Never silently truncate a fragmented map.
#[derive(Clone, Copy, Default)]
pub struct Region {
    pub start: u64,
    pub end: u64,
}

pub struct Plan {
    regions: [Region; 256],
    count: usize,
}

impl Default for Plan {
    fn default() -> Self {
        Self { regions: [Region::default(); 256], count: 0 }
    }
}

impl Plan {
    pub fn regions(&self) -> &[Region] {
        &self.regions[..self.count]
    }

    fn append(&mut self, start: u64, end: u64) -> Result<(), Error> {
        let start = start.max(1 << 20);
        if start >= end {
            return Ok(());
        }
        if self.count > 0 && self.regions[self.count - 1].end == start {
            self.regions[self.count - 1].end = end;
        } else {
            *self.regions.get_mut(self.count).ok_or(Error::TooFragmented)? = Region { start, end };
            self.count += 1;
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct MemorySummary {
    pub plan: Plan,
    pub largest_pages: u64,
    pub largest_start: u64,
    pub runs: usize,
    pub reserved: u64,
    pub loader: u64,
    pub services: u64,
    pub runtime: u64,
    pub acpi: u64,
    pub mmio: u64,
    pub unusable: u64,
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
        let mut summary = MemorySummary {
            entries: data.len() / step,
            ..Default::default()
        };
        // Sort descriptor indices instead of mutating the final firmware map.
        let mut indices = [0u16; CAPACITY / 40];
        let order = &mut indices[..summary.entries];
        for (i, index) in order.iter_mut().enumerate() {
            *index = i as u16;
        }
        let descriptor = |i: u16| &data[i as usize * step..][..step];
        order.sort_unstable_by_key(|&i| {
            u64::from_le_bytes(descriptor(i)[8..16].try_into().unwrap())
        });
        let mut end = 0;
        let mut run = 0;
        for &i in order.iter() {
            let d = descriptor(i);
            let r = range(d)?;
            if r.start < end {
                return Err(Error::Overlap);
            }
            let pages = (r.end - r.start) / 4096;
            let kind = u32::from_le_bytes(d[..4].try_into().unwrap());
            let attr = u64::from_le_bytes(d[32..40].try_into().unwrap());
            // EFI_MEMORY_RUNTIME overrides availability even for conventional pages.
            let free = kind == 7 && attr & (1 << 63) == 0;
            if free {
                summary.plan.append(r.start, r.end)?;
                if r.start != end || run == 0 {
                    summary.runs += 1;
                    run = 0;
                }
                run += pages;
                summary.free_pages += pages;
                if run > summary.largest_pages {
                    summary.largest_pages = run;
                    summary.largest_start = r.end - run * 4096;
                }
            } else {
                run = 0;
                match kind {
                    11 | 12 => summary.mmio += pages,
                    8 => summary.unusable += pages,
                    _ if attr & (1 << 63) != 0 => summary.runtime += pages,
                    1 | 2 => summary.loader += pages,
                    3 | 4 => summary.services += pages,
                    5 | 6 => summary.runtime += pages,
                    9 | 10 => summary.acpi += pages,
                    _ => summary.reserved += pages,
                }
            }
            end = r.end;
        }
        Ok(summary)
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

    #[test]
    fn joins_unsorted_neighbors_but_not_holes() {
        let bytes = [
            entry(7, 4096 * 8, 1),
            entry(7, 4096 * 3, 3),
            entry(7, 4096, 2),
            entry(7, 4096 * 9, 2),
        ]
        .concat();
        let m = info(&bytes).validate().unwrap();
        assert_eq!(
            (m.runs, m.largest_start, m.largest_pages, m.free_pages),
            (2, 4096, 5, 8)
        );
    }
    #[test]
    fn reserved_breaks_run() {
        let bytes = [entry(7, 0, 1), entry(0, 4096, 1), entry(7, 8192, 1)].concat();
        let m = info(&bytes).validate().unwrap();
        assert_eq!((m.runs, m.largest_pages, m.reserved), (2, 1, 1));
    }
    #[test]
    fn protects_runtime_pages() {
        let mut d = entry(7, 0, 8);
        d[39] = 128;
        let m = info(&d).validate().unwrap();
        assert_eq!((m.free_pages, m.runs, m.runtime), (0, 0, 8));
    }
    #[test]
    fn classifies_nonfree_and_unknown_types() {
        let mut data = Vec::new();
        for kind in 0..=16 {
            if kind != 7 {
                data.extend(entry(kind, kind as u64 * 4096, 1));
            }
        }
        let m = info(&data).validate().unwrap();
        assert_eq!(
            (
                m.loader,
                m.services,
                m.runtime,
                m.acpi,
                m.mmio,
                m.unusable,
                m.reserved,
                m.free_pages
            ),
            (2, 2, 2, 2, 2, 1, 5, 0)
        );
    }

    #[test]
    fn plan_clips_sorts_merges_and_skips_protected_pages() {
        let base = 1 << 20;
        let mut runtime = entry(7, base + 12288, 1);
        runtime[39] = 128;
        let data = [entry(7, base + 16384, 1), runtime, entry(7, base + 4096, 1),
                    entry(0, base + 8192, 1), entry(7, 0, 257)].concat();
        let m = info(&data).validate().unwrap();
        let r = m.plan.regions();
        assert_eq!(r.len(), 2);
        assert_eq!((r[0].start, r[0].end), (base, base + 8192));
        assert_eq!((r[1].start, r[1].end), (base + 16384, base + 20480));
    }

    #[test]
    fn plan_never_truncates() {
        let mut data = Vec::new();
        for i in 0..257 {
            data.extend(entry(7, (1 << 20) + i * 8192, 1));
        }
        assert_eq!(info(&data).validate().err(), Some(Error::TooFragmented));
    }
}

// Single-owner early allocator. Consume the plan so this cursor cannot be reset.
pub struct Frames {
    plan: Plan,
    index: usize,
    pub remaining: u64,
}

impl Plan {
    pub fn into_frames(self) -> Frames {
        let remaining = self.regions().iter().map(|r| (r.end - r.start) / 4096).sum();
        Frames { plan: self, index: 0, remaining }
    }
}

impl Frames {
    pub fn allocate(&mut self) -> Option<u64> {
        if self.index == self.plan.count {
            return None;
        }
        let r = &mut self.plan.regions[self.index];
        let address = r.start;
        r.start += 4096;
        if r.start == r.end {
            self.index += 1;
        }
        self.remaining -= 1;
        Some(address)
    }
}

#[test]
fn frames_skip_holes_and_stop() {
    assert_eq!(Plan::default().into_frames().allocate(), None);
    let mut plan = Plan::default();
    plan.append(0x100000, 0x102000).unwrap();
    plan.append(0x104000, 0x105000).unwrap();
    let mut frames = plan.into_frames();
    assert_eq!(frames.remaining, 3);
    for expected in [0x100000, 0x101000, 0x104000] {
        assert_eq!(frames.allocate(), Some(expected));
    }
    assert_eq!(frames.allocate(), None);
    assert_eq!(frames.allocate(), None);
    assert_eq!(frames.remaining, 0);
}
