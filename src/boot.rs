//! Versioned loader handoff and memory map validation.
#[path="mp.rs"]
pub mod mp;
pub const CAPACITY: usize = 128 * 1024;
pub const VERSION: u32 = 2;
pub const EXIT_LIMIT: u32 = 3;
pub const EFI_INVALID_PARAMETER: usize = (1usize << (usize::BITS - 1)) | 2;

// Only an invalid map key is recoverable. A new complete map and key
// must be acquired on every retry; never retry a permanently failed exit.
pub fn retry_exit(status: usize, attempt: u32) -> bool {
    status == EFI_INVALID_PARAMETER && (1..EXIT_LIMIT).contains(&attempt)
}

// Validate the metadata before reading even one byte of the map.
pub fn map_layout(size: usize, stride: usize, version: u32) -> Result<(), Error> {
    if version != 1 { return Err(Error::Protocol); }
    if size == 0 || size > CAPACITY || stride < 40 || stride % 8 != 0 || size % stride != 0 {
        return Err(Error::Layout);
    }
    Ok(())
}

#[test]
fn exit_retry_and_preflight() {
    for attempt in 0..=4 {
        assert_eq!(retry_exit(EFI_INVALID_PARAMETER, attempt), attempt == 1 || attempt == 2);
        for status in [0,1,EFI_INVALID_PARAMETER+1,usize::MAX] {
            assert!(!retry_exit(status,attempt));
        }
    }
    assert_eq!(map_layout(48,48,1),Ok(()));
    assert_eq!(map_layout(CAPACITY,64,1),Ok(()));
    for (size,stride) in [(0,48),(48,0),(48,39),(48,41),(49,48),(CAPACITY+1,48),(48,56)] {
        assert_eq!(map_layout(size,stride,1),Err(Error::Layout));
    }
    assert_eq!(map_layout(48,48,2),Err(Error::Protocol));
}

// Detect accidental changes between firmware exit and kernel validation.
pub fn map_checksum(data: &[u8]) -> u32 {
    data.iter().fold(0x811c9dc5u32, |v, &b| (v ^ b as u32).wrapping_mul(0x01000193))
}

pub fn header_ok(signature: u64, revision: u32, size: u32, services: bool) -> bool {
    let (expected, minimum) = if services {
        (u64::from_le_bytes(*b"BOOTSERV"), 328)
    } else {
        (u64::from_le_bytes(*b"IBI SYST"), 120)
    };
    signature == expected && revision >> 16 >= 2 && size >= minimum
}
// EFI_GUID in AMD64 memory order. The first three fields are little endian.
const ACPI1: [u8; 16] = [0x30,0x2d,0x9d,0xeb,0x88,0x2d,0xd3,0x11,0x9a,0x16,0,0x90,0x27,0x3f,0xc1,0x4d];
const ACPI2: [u8; 16] = [0x71,0xe8,0x68,0x88,0xf1,0xe4,0xd3,0x11,0xbc,0x22,0,0x80,0xc7,0x3c,0x88,0x81];
const SMBIOS2: [u8; 16] = [0x31,0x2d,0x9d,0xeb,0x88,0x2d,0xd3,0x11,0x9a,0x16,0,0x90,0x27,0x3f,0xc1,0x4d];
const SMBIOS3: [u8; 16] = [0x44,0x15,0xfd,0xf2,0x94,0x97,0x2c,0x4a,0x99,0x2e,0xe5,0xbb,0xcf,0x20,0xe3,0x94];

#[derive(Default)]
pub struct SystemTables {
    pub acpi: (u8, u64),
    pub smbios: (u8, u64),
}

impl SystemTables {
    pub fn record(&mut self, guid: [u8; 16], address: u64) {
        if address == 0 { return; }
        let (slot, version) = match guid {
            ACPI1 => (&mut self.acpi, 1),
            ACPI2 => (&mut self.acpi, 2),
            SMBIOS2 => (&mut self.smbios, 2),
            SMBIOS3 => (&mut self.smbios, 3),
            _ => return,
        };
        if version > slot.0 { *slot = (version, address); }
    }
}

#[test]
fn discovery_prefers_modern_entries_and_ignores_nulls() {
    let mut t = SystemTables::default();
    t.record([0; 16], 42);
    t.record(ACPI2, 0);
    t.record(SMBIOS3, 0);
    assert_eq!((t.acpi, t.smbios), ((0, 0), (0, 0)));
    t.record(ACPI1, 10);
    t.record(SMBIOS2, 20);
    assert_eq!((t.acpi, t.smbios), ((1, 10), (2, 20)));
    t.record(ACPI2, 30);
    t.record(SMBIOS3, 40);
    t.record(ACPI1, 50);
    t.record(SMBIOS2, 60);
    t.record(ACPI2, 70);
    assert_eq!((t.acpi, t.smbios), ((2, 30), (3, 40)));
}

pub struct Firmware {
    pub system: SystemTables,
    vendor: [u8; 64],
    len: usize,
    pub truncated: bool,
    pub revision: u32,
    pub tables: usize,
}

impl Firmware {
    // Capture a bounded printable label while the firmware string is live.
    pub fn capture(revision: u32, tables: usize, mut unit: impl FnMut(usize) -> u16) -> Self {
        let mut f = Self { system: SystemTables::default(), vendor: [0; 64], len: 0, truncated: false, revision, tables };
        for i in 0..64 {
            let c = unit(i);
            if c == 0 { return f; }
            f.vendor[i] = if (32..=126).contains(&c) { c as u8 } else { b'?' };
            f.len += 1;
        }
        f.truncated = true;
        f
    }

    pub fn label(&self) -> &str {
        let name = core::str::from_utf8(&self.vendor[..self.len]).unwrap_or("").trim();
        if name.is_empty() { "UNKNOWN" } else { name }
    }
}

// Firmware extension layout (relative to byte 64 of the handoff):
// revision:u32, vendor_len:u16, flags:u16, tables:u64, ACPI/SMBIOS
// addresses:u64 each, versions:u8 each, zero padding:6, vendor:64,
// checksum:u32 of the preceding 104 bytes, reserved:u32.
impl Firmware {
    fn check_wire(&self) -> Result<(),Error> {
        if self.len > self.vendor.len() || self.truncated != (self.len == self.vendor.len())
            || self.vendor[..self.len].iter().any(|&b| !(32..=126).contains(&b))
            || self.vendor[self.len..].iter().any(|&b| b != 0) {
            return Err(Error::Protocol);
        }
        let (av,aa)=self.system.acpi;
        let (sv,sa)=self.system.smbios;
        if !matches!((av,aa),(0,0)|(1|2,1..=u64::MAX))
            || !matches!((sv,sa),(0,0)|(2|3,1..=u64::MAX))
            || self.tables < usize::from(av != 0)+usize::from(sv != 0) {
            return Err(Error::Protocol);
        }
        Ok(())
    }

    fn encode_wire(&self, out: &mut [u8]) -> Result<(),Error> {
        if out.len() != FIRMWARE_BYTES { return Err(Error::Layout); }
        self.check_wire()?;
        out.fill(0);
        out[..4].copy_from_slice(&self.revision.to_le_bytes());
        out[4..6].copy_from_slice(&(self.len as u16).to_le_bytes());
        out[6..8].copy_from_slice(&u16::from(self.truncated).to_le_bytes());
        out[8..16].copy_from_slice(&(self.tables as u64).to_le_bytes());
        out[16..24].copy_from_slice(&self.system.acpi.1.to_le_bytes());
        out[24..32].copy_from_slice(&self.system.smbios.1.to_le_bytes());
        out[32]=self.system.acpi.0;
        out[33]=self.system.smbios.0;
        out[40..104].copy_from_slice(&self.vendor);
        let checksum=map_checksum(&out[..104]);
        out[104..108].copy_from_slice(&checksum.to_le_bytes());
        Ok(())
    }

    fn decode_wire(wire: &[u8]) -> Result<Self,Error> {
        if wire.len() != FIRMWARE_BYTES { return Err(Error::Layout); }
        let u16_at=|i| u16::from_le_bytes(wire[i..i+2].try_into().unwrap());
        let u32_at=|i| u32::from_le_bytes(wire[i..i+4].try_into().unwrap());
        let u64_at=|i| u64::from_le_bytes(wire[i..i+8].try_into().unwrap());
        let flags=u16_at(6);
        if flags > 1 || wire[34..40].iter().any(|&v|v!=0) || u32_at(108)!=0 {
            return Err(Error::Protocol);
        }
        let f=Self {
            system: SystemTables { acpi:(wire[32],u64_at(16)), smbios:(wire[33],u64_at(24)) },
            vendor: wire[40..104].try_into().unwrap(), len:u16_at(4) as usize,
            truncated:flags==1, revision:u32_at(0),
            tables:usize::try_from(u64_at(8)).map_err(|_|Error::Layout)?,
        };
        f.check_wire()?;
        if map_checksum(&wire[..104]) != u32_at(104) { return Err(Error::Integrity); }
        Ok(f)
    }

    pub fn vendor_len(&self) -> usize { self.len }
}

pub fn config_ok(base: usize, count: usize) -> bool {
    count == 0 || (base != 0 && base % 8 == 0 &&
        count.checked_mul(24).and_then(|bytes| base.checked_add(bytes)).is_some())
}

#[test]
fn firmware_boundaries() {
    assert_eq!(Firmware::capture(0, 0, |_| 0).label(), "UNKNOWN");
    let f = Firmware::capture(42, 3, |i| [65, 10, 0xffff, 0][i]);
    assert_eq!(f.label(), "A??");
    assert!(!f.truncated);
    let long = Firmware::capture(1, 0, |i| { assert!(i < 64); 88 });
    assert!(long.truncated);
    assert_eq!(long.label().len(), 64);
    assert!(config_ok(0, 0) && config_ok(4096, 10));
    assert!(!config_ok(0, 1) && !config_ok(9, 1));
    assert!(!config_ok(8, usize::MAX) && !config_ok(usize::MAX - 7, 1));
    assert!(!header_ok(0x5453595320494249, 0x20000, 104, false));
}

pub struct BootInfo<'a, F> {
    pub version: u32,
    pub firmware: Firmware,
    pub mp: mp::Snapshot,
    pub uefi_revision: u32,
    pub exit_attempt: u32,
    pub checksum: u32,
    pub framebuffer: Option<F>,
    pub map: &'a [u8],
    pub stride: usize,
    pub descriptor_version: u32,
}

// Wire ABI v6 extends the fixed packet with the pointer-free MP snapshot.
pub const HANDOFF_ABI: u16 = 6;
pub const HANDOFF_SIZE: usize = MP_OFFSET + mp::BYTES;
pub const FIRMWARE_OFFSET: usize = 64;
pub const FIRMWARE_BYTES: usize = 112;
pub const FRAMEBUFFER_OFFSET: usize = FIRMWARE_OFFSET + FIRMWARE_BYTES;
pub const IMAGE_OFFSET: usize = FRAMEBUFFER_OFFSET + 64;
pub const MP_OFFSET: usize = IMAGE_OFFSET + 32;
const HANDOFF_MAGIC: &[u8; 8] = b"VELIXHOF";
const EXITED_BOOT_SERVICES: u32 = 1;
const IMAGE_STATIC: u32 = 1; // backing storage retained by the loader image

#[derive(Debug, PartialEq, Eq)]
struct Handoff {
    map_bytes: u32,
    stride: u32,
    descriptor_version: u32,
    checksum: u32,
    uefi_revision: u32,
    exit_attempt: u32,
    map_addr: u64,
    map_capacity: u32,
}

impl Handoff {
    fn check(&self) -> Result<(), Error> {
        if self.uefi_revision >> 16 < 2 || !(1..=EXIT_LIMIT).contains(&self.exit_attempt) {
            return Err(Error::Protocol);
        }
        map_layout(self.map_bytes as usize, self.stride as usize, self.descriptor_version)?;
        if self.map_capacity as usize > CAPACITY || self.map_capacity % 8 != 0
            || self.map_bytes > self.map_capacity { return Err(Error::Layout); }
        if self.map_addr == 0 || self.map_addr % 8 != 0
            || self.map_addr.checked_add(self.map_capacity as u64).is_none() { return Err(Error::Range); }
        Ok(())
    }

    fn decode(wire: &[u8]) -> Result<Self, Error> {
        if wire.len() != HANDOFF_SIZE { return Err(Error::Layout); }
        let u16_at = |p| u16::from_le_bytes(wire[p..p+2].try_into().unwrap());
        let u32_at = |p| u32::from_le_bytes(wire[p..p+4].try_into().unwrap());
        if &wire[..8] != HANDOFF_MAGIC || u16_at(8) != HANDOFF_ABI
            || u16_at(10) as usize != HANDOFF_SIZE || u32_at(12) != EXITED_BOOT_SERVICES
            || u32_at(40) != VERSION || u32_at(44) != 0 || u32_at(60) != IMAGE_STATIC {
            return Err(Error::Protocol);
        }
        let h = Self {
            map_bytes: u32_at(16), stride: u32_at(20), descriptor_version: u32_at(24),
            checksum: u32_at(28), uefi_revision: u32_at(32), exit_attempt: u32_at(36),
            map_addr: u64::from_le_bytes(wire[48..56].try_into().unwrap()), map_capacity: u32_at(56),
        };
        h.check()?;
        Ok(h)
    }

    fn encode(&self) -> Result<[u8; HANDOFF_SIZE], Error> {
        self.check()?;
        let mut wire = [0; HANDOFF_SIZE];
        wire[..8].copy_from_slice(HANDOFF_MAGIC);
        wire[8..10].copy_from_slice(&HANDOFF_ABI.to_le_bytes());
        wire[10..12].copy_from_slice(&(HANDOFF_SIZE as u16).to_le_bytes());
        for (i,word) in [EXITED_BOOT_SERVICES,self.map_bytes,self.stride,self.descriptor_version,
            self.checksum,self.uefi_revision,self.exit_attempt,VERSION,0].into_iter().enumerate() {
            let at = 12+i*4;
            wire[at..at+4].copy_from_slice(&word.to_le_bytes());
        }
        wire[48..56].copy_from_slice(&self.map_addr.to_le_bytes());
        wire[56..60].copy_from_slice(&self.map_capacity.to_le_bytes());
        wire[60..64].copy_from_slice(&IMAGE_STATIC.to_le_bytes());
        Ok(wire)
    }
}

// Call only after a successful ExitBootServices. No EFI pointers are encoded.
pub fn encode_handoff(size: usize, stride: usize, descriptor_version: u32,
    checksum: u32, uefi_revision: u32, exit_attempt: u32, map_addr: u64, map_capacity: usize, firmware: &Firmware, mp_snapshot: &mp::Snapshot)
    -> Result<[u8;HANDOFF_SIZE], Error> {
    let mut wire = Handoff {
        map_bytes: u32::try_from(size).map_err(|_| Error::Layout)?,
        stride: u32::try_from(stride).map_err(|_| Error::Layout)?,
        descriptor_version, checksum, uefi_revision, exit_attempt, map_addr,
        map_capacity: u32::try_from(map_capacity).map_err(|_| Error::Layout)?,
    }.encode()?;
    firmware.encode_wire(&mut wire[FIRMWARE_OFFSET..FRAMEBUFFER_OFFSET])?;
    wire[MP_OFFSET..].copy_from_slice(&mp_snapshot.encode().map_err(mp_error)?);
    Ok(wire)
}

impl<'a,F> BootInfo<'a,F> {
    // Decode and validate the metadata and the actual supplied bytes before
    // constructing the kernel-side native view. The complete descriptor
    // ranges/overlap are independently validated by validate() later.
    pub fn from_wire(wire: &[u8], backing: &'a [u8], framebuffer: Option<F>)
        -> Result<Self, Error> {
        let h = Handoff::decode(wire)?;
        let firmware = Firmware::decode_wire(&wire[FIRMWARE_OFFSET..FRAMEBUFFER_OFFSET])?;
        let mp = mp::Snapshot::decode(&wire[MP_OFFSET..]).map_err(mp_error)?;
        // Compare with trusted kernel-owned backing, never create a slice
        // from the untrusted address. Only the initialized map prefix is used.
        if h.map_capacity as usize != backing.len() { return Err(Error::Layout); }
        if h.map_addr != backing.as_ptr() as u64 { return Err(Error::Range); }
        let map = backing.get(..h.map_bytes as usize).ok_or(Error::Layout)?;
        if map_checksum(map) != h.checksum { return Err(Error::Integrity); }
        map_in_loader(map,h.stride as usize,h.map_addr,h.map_capacity as u64)?;
        Ok(Self {
            version: VERSION, firmware, mp, uefi_revision: h.uefi_revision,
            exit_attempt: h.exit_attempt, checksum: h.checksum, framebuffer, map,
            stride: h.stride as usize, descriptor_version: h.descriptor_version,
        })
    }
}

fn mp_error(e:mp::Error)->Error{
    match e{mp::Error::Layout=>Error::Layout,mp::Error::Checksum=>Error::Integrity,mp::Error::Fields=>Error::Protocol}
}

#[derive(Debug, PartialEq)]
pub enum Error {
    Protocol,
    Integrity,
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

// Prove every byte of the retained backing range is covered by one or
// more EFI LoaderCode/LoaderData descriptors. These are excluded from the
// physical allocator. Validated metadata bounds the scan; each pass advances.
fn map_in_loader(map: &[u8], stride: usize, address: u64, capacity: u64) -> Result<(),Error> {
    let end = address.checked_add(capacity).ok_or(Error::Range)?;
    if capacity == 0 { return Err(Error::Range); }
    let mut cursor = address;
    while cursor < end {
        let mut next = cursor;
        for d in map.chunks_exact(stride) {
            let kind = u32::from_le_bytes(d[..4].try_into().unwrap());
            if kind != 1 && kind != 2 { continue; }
            let r = range(d)?;
            if r.start <= cursor && cursor < r.end { next = next.max(r.end); }
        }
        if next == cursor { return Err(Error::Range); }
        cursor = next.min(end);
    }
    Ok(())
}

// Validate a retained extent against the final memory-map layout before
// switching away from firmware-owned resources.
pub fn check_retained_map(map:&[u8],stride:usize,version:u32,address:u64,bytes:u64) -> Result<(),Error> {
    map_layout(map.len(),stride,version)?;
    map_in_loader(map,stride,address,bytes)
}

impl<F> BootInfo<'_, F> {
    // Additional retained image storage (e.g. the entry handoff packet).
    pub fn check_retained_range(&self,address:u64,bytes:u64) -> Result<(),Error> {
        check_retained_map(self.map,self.stride,self.descriptor_version,address,bytes)
    }

    pub fn validate(&self) -> Result<MemorySummary, Error> {
        if self.version != VERSION
            || self.uefi_revision >> 16 < 2 || !(1..=EXIT_LIMIT).contains(&self.exit_attempt) {
            return Err(Error::Protocol);
        }
        let data = self.map;
        let step = self.stride;
        map_layout(data.len(), step, self.descriptor_version)?;
        if map_checksum(data) != self.checksum {
            return Err(Error::Integrity);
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
            // Exclude write/read protected, read-only and UEFI
            // specific-purpose memory from the ordinary RAM pool.
            const EXCLUDED: u64 = (1 << 63) | 0x40000 | 0x20000 | 0x2000 | 0x1000;
            let free = kind == 7 && attr & EXCLUDED == 0;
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
            firmware: Firmware::capture(0, 0, |_| 0),
            mp: mp::Snapshot::unavailable(mp::ABSENT,mp::NOT_FOUND),
            uefi_revision: 0x20000,
            exit_attempt: 1,
            checksum: map_checksum(map),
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
    // Use real aligned backing, and describe its page range as LoaderData.
    #[repr(align(8))]
    struct Backing([u8; 144]);

    impl Backing {
        fn init(&mut self) -> u64 {
            let addr=self.0.as_ptr() as u64;
            let start=addr & !4095;
            let pages=(addr-start+self.0.len() as u64+4095)/4096;
            self.0[..48].copy_from_slice(&entry(2,start,pages));
            self.0[48..96].copy_from_slice(&entry(7,0x100000,2));
            addr
        }
    }

    #[test]
    fn wire_layout_and_roundtrip() {
        let mut backing=Backing([0;144]);
        let addr=backing.init();
        let mut fw=Firmware::capture(42,3,|i| [65,66,0][i]);
        fw.system.record(ACPI2,0x1000);
        fw.system.record(SMBIOS3,0x2000);
        let wire = encode_handoff(96,48,1,map_checksum(&backing.0[..96]),0x20046,2,addr,144,&fw,&mp::Snapshot::unavailable(mp::ABSENT,mp::NOT_FOUND)).unwrap();
        assert_eq!(&wire[..16], b"VELIXHOF\x06\x00\x38\x0d\x01\x00\x00\x00");
        assert_eq!(&wire[16..28], &[96,0,0,0,48,0,0,0,1,0,0,0]);
        assert_eq!(&wire[32..48], &[0x46,0,2,0,2,0,0,0,2,0,0,0,0,0,0,0]);
        assert_eq!(&wire[48..56], &addr.to_le_bytes());
        assert_eq!(&wire[56..64], &[144,0,0,0,1,0,0,0]);
        assert_eq!(&wire[64..72], &[42,0,0,0,2,0,0,0]);
        assert_eq!(&wire[96..104], &[2,3,0,0,0,0,0,0]);
        assert_eq!(&wire[104..106], b"AB");
        let boot = BootInfo::from_wire(&wire,&backing.0,None::<()>).unwrap();
        assert_eq!(boot.firmware.label(),"AB");
        assert_eq!(boot.mp.state,mp::ABSENT);
        assert_eq!(boot.mp.status,mp::NOT_FOUND);
        assert_eq!(boot.firmware.revision,42);
        assert_eq!(boot.firmware.tables,3);
        assert_eq!((boot.firmware.system.acpi,boot.firmware.system.smbios),((2,0x1000),(3,0x2000)));
        assert_eq!(boot.exit_attempt,2);
        assert_eq!(boot.map.len(),96);
        assert_eq!(boot.check_retained_range(addr,144),Ok(()));
        assert_eq!(boot.check_retained_range(0x100000,16),Err(Error::Range));
        assert_eq!(boot.check_retained_range(addr,0),Err(Error::Range));
        assert_eq!(check_retained_map(boot.map,0,1,addr,144),Err(Error::Layout));
        assert_eq!(check_retained_map(boot.map,48,2,addr,144),Err(Error::Protocol));
        assert_eq!(boot.validate().unwrap().free_pages,2);
    }

    #[test]
    fn wire_rejects_bad_metadata_and_buffers() {
        let mut backing=Backing([0;144]);
        let addr=backing.init();
        let fw=Firmware::capture(0,0,|_|0);
        let wire=encode_handoff(96,48,1,map_checksum(&backing.0[..96]),0x20046,1,addr,144,&fw,&mp::Snapshot::unavailable(mp::ABSENT,mp::NOT_FOUND)).unwrap();
        let decode = |bytes: &[u8], data: &[u8]| {
            BootInfo::from_wire(bytes,data,None::<()>).err()
        };
        for len in 0..HANDOFF_SIZE { assert_eq!(decode(&wire[..len],&backing.0),Some(Error::Layout)); }
        let mut extra = wire.to_vec();
        extra.push(0);
        assert_eq!(decode(&extra,&backing.0),Some(Error::Layout));
        for offset in [0,8,10,12,24,32+2,36,40,44,60] {
            let mut bad = wire;
            bad[offset] ^= if offset == 32+2 { 2 } else { 1 };
            assert_eq!(decode(&bad,&backing.0),Some(Error::Protocol),"offset {}",offset);
        }
        for offset in [16,20,56] {
            let mut bad = wire;
            bad[offset] ^= 1;
            assert_eq!(decode(&bad,&backing.0),Some(Error::Layout),"offset {}",offset);
        }
        for address in [0,addr+1,addr+8,u64::MAX-7] {
            let mut bad=wire;
            bad[48..56].copy_from_slice(&address.to_le_bytes());
            assert_eq!(decode(&bad,&backing.0),Some(Error::Range));
        }
        assert_eq!(decode(&wire,&backing.0[..96]),Some(Error::Layout));
        backing.0[48] ^= 1;
        assert_eq!(decode(&wire,&backing.0),Some(Error::Integrity));
        assert_eq!(encode_handoff(usize::MAX,48,1,0,0x20046,1,addr,144,&fw,&mp::Snapshot::unavailable(mp::ABSENT,mp::NOT_FOUND)),Err(Error::Layout));
        assert_eq!(encode_handoff(96,48,1,0,0x20046,0,addr,144,&fw,&mp::Snapshot::unavailable(mp::ABSENT,mp::NOT_FOUND)),Err(Error::Protocol));
        assert_eq!(encode_handoff(96,48,1,0,0x20046,1,addr,48,&fw,&mp::Snapshot::unavailable(mp::ABSENT,mp::NOT_FOUND)),Err(Error::Layout));
    }

    #[test]
    fn firmware_wire_rejects_bad_fields_and_checksum() {
        let mut wire=[0;FIRMWARE_BYTES];
        let f=Firmware::capture(0x42,2,|i| [65,66,0][i]);
        f.encode_wire(&mut wire).unwrap();
        for offset in [0,40,104] {
            let mut bad=wire;
            bad[offset]^=1; // still semantically valid, checksum must fail
            assert_eq!(Firmware::decode_wire(&bad).err(),Some(Error::Integrity));
        }
        for (offset,value) in [(4,65),(6,2),(34,1),(42,1),(108,1),(32,2),(33,3),(16,1),(24,1),(40,0)] {
            let mut bad=wire;
            bad[offset]=value;
            assert_eq!(Firmware::decode_wire(&bad).err(),Some(Error::Protocol),"offset {}",offset);
        }
        assert_eq!(Firmware::decode_wire(&wire[..111]).err(),Some(Error::Layout));
        let long=Firmware::capture(0,0,|_|88);
        long.encode_wire(&mut wire).unwrap();
        let decoded=Firmware::decode_wire(&wire).unwrap();
        assert!(decoded.truncated && decoded.vendor_len()==64);
        let empty=Firmware::capture(0,0,|_|0);
        empty.encode_wire(&mut wire).unwrap();
        assert_eq!(Firmware::decode_wire(&wire).unwrap().label(),"UNKNOWN");
        let mut invalid=empty;
        invalid.system.record(ACPI2,1); // table count cannot be zero
        assert_eq!(invalid.encode_wire(&mut wire),Err(Error::Protocol));
    }

    #[test]
    fn backing_coverage_rejects_holes_and_non_loader_memory() {
        let a=entry(1,0x1000,1);
        let b=entry(2,0x2000,1);
        let map=[b,a].concat(); // unsorted, adjacent loader ranges
        assert_eq!(map_in_loader(&map,48,0x1800,0x1800),Ok(()));
        assert_eq!(map_in_loader(&map,48,0x1800,0x1801),Err(Error::Range));
        let hole=[a,entry(2,0x3000,1)].concat();
        assert_eq!(map_in_loader(&hole,48,0x1800,0x2000),Err(Error::Range));
        for kind in [0,3,4,7,9,11] {
            let map=[a,entry(kind,0x2000,1)].concat();
            assert_eq!(map_in_loader(&map,48,0x1800,0x1000),Err(Error::Range));
        }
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
    fn validates_handoff() {
        let data = entry(7, 0x100000, 1);
        let mut b = info(&data);
        for attempt in [0, EXIT_LIMIT + 1] {
            b.exit_attempt = attempt;
            assert_eq!(b.validate().err(), Some(Error::Protocol));
        }
        b.exit_attempt = EXIT_LIMIT;
        assert!(b.validate().is_ok());
        b.checksum ^= 1;
        assert_eq!(b.validate().err(), Some(Error::Integrity));
        assert!(header_ok(0x5453595320494249, 0x20000, 120, false));
        assert!(header_ok(0x56524553544f4f42, 0x20000, 376, true));
        assert!(!header_ok(0x56524553544f4f42, 0x20000, 320, true));
        assert!(!header_ok(0, 0x20000, 120, false));
        assert!(!header_ok(0x5453595320494249, 0x10000, 120, false));
    }
    #[test]
    fn rejects_versions() {
        let mut b = info(&[0; 48]);
        b.version = 1;
        assert_eq!(b.validate().err(), Some(Error::Protocol));
        b.version = VERSION;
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
    fn protected_memory_breaks_free_runs() {
        for flag in [0x1000u64, 0x2000, 0x20000, 0x40000] {
            let mut middle = entry(7, 0x101000, 1);
            middle[32..40].copy_from_slice(&flag.to_le_bytes());
            let data = [entry(7, 0x100000, 1), middle, entry(7, 0x102000, 1)].concat();
            let m = info(&data).validate().unwrap();
            assert_eq!((m.free_pages, m.reserved, m.plan.regions().len()), (2, 1, 2));
            let mut f = m.plan.into_frames();
            assert_eq!(f.alloc_page(), Some(0x100000));
            assert_eq!(f.alloc_page(), Some(0x102000));
            assert_eq!(f.alloc_page(), None);
        }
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

#[derive(Debug, PartialEq)]
pub enum FreeError {
    Invalid,
    DoubleFree,
    Full,
}

pub struct Frames {
    plan: Plan,
    index: usize,
    next: u64,
    recycled: [u64; 256],
    len: usize,
    pub allocations: u64,
    pub releases: u64,
    pub remaining: u64,
}

impl Plan {
    pub fn into_frames(self) -> Frames {
        let remaining = self.regions().iter().map(|r| (r.end - r.start) / 4096).sum();
        let next = self.regions().first().map_or(0, |r| r.start);
        Frames { allocations: 0, releases: 0, plan: self, index: 0, next, recycled: [0; 256], len: 0, remaining }
    }
}

impl Frames {
    pub fn alloc_page(&mut self) -> Option<u64> {
        let address = if self.len > 0 {
            self.len -= 1;
            self.recycled[self.len]
        } else {
            let regions = self.plan.regions();
            let r = regions.get(self.index)?;
            let address = self.next;
            self.next += 4096;
            if self.next == r.end {
                self.index += 1;
                self.next = regions.get(self.index).map_or(0, |r| r.start);
            }
            address
        };
        self.allocations = self.allocations.saturating_add(1);
        self.remaining -= 1;
        Some(address)
    }

    // The caller must own the page and retire users before returning it.
    // On error the allocator state is unchanged.
    pub fn free_page(&mut self, address: u64) -> Result<(), FreeError> {
        let issued = self.plan.regions().iter().enumerate().any(|(i, r)| {
            r.start <= address && address < r.end &&
                (i < self.index || (i == self.index && address < self.next))
        });
        if address % 4096 != 0 || !issued {
            return Err(FreeError::Invalid);
        }
        if self.recycled[..self.len].contains(&address) {
            return Err(FreeError::DoubleFree);
        }
        *self.recycled.get_mut(self.len).ok_or(FreeError::Full)? = address;
        self.len += 1;
        self.releases = self.releases.saturating_add(1);
        self.remaining += 1;
        Ok(())
    }
}

#[test]
fn recycle_after_exhaustion() {
    let mut p = Plan::default();
    p.append(0x100000, 0x102000).unwrap();
    p.append(0x104000, 0x105000).unwrap();
    let mut f = p.into_frames();
    let a = f.alloc_page().unwrap();
    for bad in [0, a + 1, a + 4096, 0x104000] {
        assert_eq!(f.free_page(bad), Err(FreeError::Invalid));
    }
    let b = f.alloc_page().unwrap();
    let c = f.alloc_page().unwrap();
    assert_eq!(f.free_page(0x103000), Err(FreeError::Invalid));
    f.free_page(a).unwrap();
    f.free_page(c).unwrap();
    assert_eq!(f.free_page(a), Err(FreeError::DoubleFree));
    assert_eq!(f.remaining, 2);
    assert_eq!(f.alloc_page(), Some(c));
    assert_eq!(f.alloc_page(), Some(a));
    assert_eq!(f.alloc_page(), None);
    assert_ne!(a, b);
    assert_eq!(f.remaining, 0);
}

#[test]
fn full_recycle_stack_preserves_ownership() {
    let mut p = Plan::default();
    p.append(0x100000, 0x201000).unwrap();
    let mut f = p.into_frames();
    let pages: Vec<_> = (0..257).map(|_| f.alloc_page().unwrap()).collect();
    for &page in &pages[..256] { f.free_page(page).unwrap(); }
    assert_eq!(f.free_page(pages[256]), Err(FreeError::Full));
    assert_eq!(f.remaining, 256);
    assert_eq!(f.alloc_page(), Some(pages[255]));
    f.free_page(pages[256]).unwrap();
}

#[test]
fn frames_skip_holes_and_stop() {
    assert_eq!(Plan::default().into_frames().alloc_page(), None);
    let mut plan = Plan::default();
    plan.append(0x100000, 0x102000).unwrap();
    plan.append(0x104000, 0x105000).unwrap();
    let mut frames = plan.into_frames();
    assert_eq!(frames.remaining, 3);
    for expected in [0x100000, 0x101000, 0x104000] {
        assert_eq!(frames.alloc_page(), Some(expected));
    }
    assert_eq!(frames.alloc_page(), None);
    assert_eq!(frames.alloc_page(), None);
    assert_eq!(frames.remaining, 0);
}

#[test]
fn stress_accounting() {
    let mut p = Plan::default();
    p.append(0x100000, 0x200000).unwrap();
    let mut f = p.into_frames();
    for round in 1..=128 {
        let mut live = std::collections::BTreeSet::new();
        for _ in 0..256 {
            assert!(live.insert(f.alloc_page().unwrap()));
        }
        assert_eq!(f.alloc_page(), None);
        assert_eq!(f.remaining, 0);
        for page in live {
            f.free_page(page).unwrap();
            assert_eq!(f.free_page(page), Err(FreeError::DoubleFree));
        }
        assert_eq!((f.allocations, f.releases, f.remaining), (round*256, round*256, 256));
    }
}

impl Frames {
    // All or nothing: low-memory boots must not lose the first page.
    pub fn boot_pair(&mut self) -> Option<(u64, u64)> {
        if self.remaining < 2 { return None; }
        let a = self.alloc_page()?;
        let b = self.alloc_page()?;
        Some((a, b))
    }

    pub fn balanced(&self, total: u64) -> bool {
        matches!((total.checked_sub(self.remaining), self.allocations.checked_sub(self.releases)),
                 (Some(used), Some(net)) if used == net)
    }
}

#[test]
fn low_memory_boot_is_atomic() {
    for count in 0..=2 {
        let mut plan = Plan::default();
        plan.append(0x100000, 0x100000 + count * 4096).unwrap();
        let mut frames = plan.into_frames();
        assert_eq!(frames.boot_pair().is_some(), count == 2);
        if count < 2 {
            assert_eq!((frames.remaining, frames.allocations), (count, 0));
        }
        assert!(frames.balanced(count));
        frames.releases = 3;
        assert!(!frames.balanced(count));
    }
}
