//! RSDP discovery. Bounded reads through the inherited identity map.
#[derive(Debug, PartialEq)]
pub struct Roots {
    pub revision: u8,
    pub rsdt: u32,
    pub xsdt: u64,
}

fn checksum(bytes: &[u8]) -> bool {
    bytes.iter().fold(0u8, |sum, &x| sum.wrapping_add(x)) == 0
}

pub fn parse(bytes: &[u8]) -> Result<Roots, &'static str> {
    if bytes.len() < 20 { return Err("short"); }
    if &bytes[..8] != b"RSD PTR " { return Err("signature"); }
    if !checksum(&bytes[..20]) { return Err("legacy checksum"); }
    let revision = bytes[15];
    let rsdt = u32::from_le_bytes(bytes[16..20].try_into().unwrap());
    let xsdt = match revision {
        0 => 0,
        1 => return Err("reserved revision"),
        _ => {
            if bytes.len() < 36 { return Err("short extension"); }
            let len = u32::from_le_bytes(bytes[20..24].try_into().unwrap()) as usize;
            if !(36..=bytes.len()).contains(&len) { return Err("length"); }
            if !checksum(&bytes[..len]) { return Err("extended checksum"); }
            u64::from_le_bytes(bytes[24..32].try_into().unwrap())
        }
    };
    if rsdt == 0 && xsdt == 0 { return Err("no roots"); }
    Ok(Roots { revision, rsdt, xsdt })
}

// Caller supplies the validated UEFI map and inherited identity mapping.
fn extent(addr: u64, map: &[u8], stride: usize) -> Result<usize, &'static str> {
    if addr < 4096 || addr >= (1 << 47) { return Err("missing or invalid address"); }
    let available = map.chunks_exact(stride).find_map(|d| {
        let kind = u32::from_le_bytes(d[..4].try_into().unwrap());
        let start = u64::from_le_bytes(d[8..16].try_into().unwrap());
        let pages = u64::from_le_bytes(d[24..32].try_into().unwrap());
        let attr = u64::from_le_bytes(d[32..40].try_into().unwrap());
        let end = (start + pages * 4096).min(1 << 47);
        if matches!(kind, 3..=6 | 9 | 10) && attr & 0x2000 == 0 && start <= addr && addr < end {
            Some((end - addr) as usize)
        } else { None }
    }).ok_or("outside readable firmware memory")?;
    Ok(available)
}

pub unsafe fn inspect(addr: u64, map: &[u8], stride: usize) -> Result<Roots, &'static str> {
    let available = extent(addr, map, stride)?;
    let mut buf = [0u8; 256];
    let mut len = 20;
    for offset in 0..buf.len() {
        if offset == len { break; }
        if offset >= available { return Err("descriptor boundary"); }
        buf[offset] = core::ptr::read_volatile((addr + offset as u64) as *const u8);
        if offset == 19 && buf[15] >= 2 { len = 24; }
        if offset == 23 {
            len = u32::from_le_bytes(buf[20..24].try_into().unwrap()) as usize;
            if !(36..=buf.len()).contains(&len) { return Err("unsupported length"); }
        }
    }
    parse(&buf[..len])
}

#[test]
fn legacy_extended_and_corruption() {
    fn fix(b: &mut [u8], index: usize) {
        b[index] = 0;
        b[index] = b.iter().fold(0u8, |sum, x| sum.wrapping_sub(*x));
    }
    let mut b = [0; 36];
    b[..8].copy_from_slice(b"RSD PTR ");
    b[18] = 1;
    fix(&mut b[..20], 8);
    assert_eq!(parse(&b[..20]).unwrap().rsdt, 65536);
    b[15] = 2;
    b[20] = 36;
    b[28] = 1;
    fix(&mut b[..20], 8);
    fix(&mut b, 32);
    assert_eq!(parse(&b).unwrap().xsdt, 1u64 << 32);
    for n in 0..36 { assert!(parse(&b[..n]).is_err()); }
    b[32] ^= 1;
    assert_eq!(parse(&b), Err("extended checksum"));
    b[20] = 35;
    assert_eq!(parse(&b), Err("length"));
    b[8] ^= 1;
    assert_eq!(parse(&b), Err("legacy checksum"));
    b[0] = 0;
    assert_eq!(parse(&b), Err("signature"));
}

const HEADER: usize = 36;

fn header(available: usize, mut byte: impl FnMut(usize) -> u8) -> Result<([u8; 4], usize), &'static str> {
    if available < HEADER { return Err("short SDT"); }
    let sig = core::array::from_fn(|i| byte(i));
    let len = u32::from_le_bytes(core::array::from_fn(|i| byte(i+4))) as usize;
    if !(HEADER..=available.min(65536)).contains(&len) { return Err("SDT length"); }
    if (0..len).fold(0u8, |sum, i| sum.wrapping_add(byte(i))) != 0 {
        return Err("SDT checksum");
    }
    Ok((sig, len))
}

fn entries(sig: [u8;4], len: usize, width: usize) -> Result<usize, &'static str> {
    let name = match width { 4 => *b"RSDT", 8 => *b"XSDT", _ => return Err("width") };
    if sig != name { return Err("root signature"); }
    let bytes = len.checked_sub(HEADER).ok_or("short root")?;
    if bytes == 0 || bytes % width != 0 || bytes / width > 256 { return Err("root layout"); }
    Ok(bytes / width)
}

#[derive(Default)]
pub struct Inventory {
    pub count: usize,
    pub rejected: usize,
    pub madt: u64,
    pub fadt: u64,
    pub hpet: u64,
}

// Firmware tables must remain stable and identity mapped for this scan.
pub unsafe fn scan(addr: u64, width: usize, map: &[u8], stride: usize) -> Result<Inventory, &'static str> {
    let read = |base: u64, i: usize| core::ptr::read_volatile((base + i as u64) as *const u8);
    let inspect_table = |base| header(extent(base, map, stride)?, |i| read(base, i));
    let (sig, len) = inspect_table(addr)?;
    let count = entries(sig, len, width)?;
    let mut result = Inventory { count, ..Default::default() };
    for n in 0..count {
        let mut bytes = [0u8; 8];
        for i in 0..width { bytes[i] = read(addr, HEADER + n * width + i); }
        let child = u64::from_le_bytes(bytes);
        match inspect_table(child) {
            Ok((tag, _)) => match &tag {
                b"APIC" => result.madt = child,
                b"FACP" => result.fadt = child,
                b"HPET" => result.hpet = child,
                _ => {}
            },
            Err(_) => result.rejected += 1,
        }
    }
    Ok(result)
}

#[test]
fn sdt_validation() {
    let mut data = [0u8; 44];
    data[..4].copy_from_slice(b"XSDT");
    data[4] = 44;
    data[9] = data.iter().fold(0u8, |a, b| a.wrapping_sub(*b));
    assert_eq!(header(44, |i| data[i]), Ok((*b"XSDT", 44)));
    assert!(header(43, |i| data[i]).is_err());
    data[43] ^= 1;
    assert!(header(44, |i| data[i]).is_err());
    assert_eq!(entries(*b"RSDT", 44, 4), Ok(2));
    assert_eq!(entries(*b"XSDT", 44, 8), Ok(1));
    assert!(entries(*b"RSDT", 44, 8).is_err());
    assert!(entries(*b"XSDT", 43, 8).is_err());
    assert!(entries(*b"XSDT", 36+257*8, 8).is_err());
}

#[derive(Debug, PartialEq)]
pub enum Controller {
    Cpu(u32),
    Io(u8, u32, u32),
}

fn records(len: usize, byte: impl Fn(usize) -> u8, mut emit: impl FnMut(Controller))
    -> Result<(usize, usize), &'static str> {
    if len < 44 { return Err("short MADT"); }
    let word = |p: usize| u32::from_le_bytes(core::array::from_fn(|i| byte(p+i)));
    let (mut cpus, mut ios) = (0, 0);
    let mut p = 44;
    while p < len {
        if len-p < 2 { return Err("short record"); }
        let kind = byte(p);
        let size = byte(p+1) as usize;
        let minimum = match kind { 0 => 8, 1 => 12, 9 => 16, _ => 2 };
        if size < minimum || size > len-p { return Err("record length"); }
        match kind {
            0 | 9 => {
                let (id, flags) = if kind == 0 {
                    (byte(p+3) as u32, word(p+4))
                } else { (word(p+4), word(p+8)) };
                if flags & 1 != 0 {
                    cpus += 1;
                    emit(Controller::Cpu(id));
                }
            }
            1 => {
                ios += 1;
                emit(Controller::Io(byte(p+2), word(p+4), word(p+8)));
            }
            _ => {}
        }
        p += size;
    }
    Ok((cpus, ios))
}

// Same stable firmware mapping as scan. Validate all records before reporting.
pub unsafe fn madt(addr: u64, map: &[u8], stride: usize, emit: impl FnMut(Controller))
    -> Result<(usize, usize), &'static str> {
    let get = |i: usize| core::ptr::read_volatile((addr + i as u64) as *const u8);
    let (tag, len) = header(extent(addr, map, stride)?, get)?;
    if tag != *b"APIC" { return Err("signature"); }
    records(len, get, |_| {})?;
    records(len, get, emit)
}

#[test]
fn mixed_controllers() {
    let mut b = vec![0u8; 44];
    b.extend([0,8,0,3,1,0,0,0, 0,8,1,4,2,0,0,0, 77,2]);
    b.extend([9,16,0,0,1,2,0,0,1,0,0,0,7,0,0,0]);
    b.extend([1,12,5,0,0,0,192,254,24,0,0,0]);
    let mut seen = Vec::new();
    assert_eq!(records(b.len(), |i| b[i], |r| seen.push(r)), Ok((2,1)));
    assert_eq!(seen, [Controller::Cpu(3), Controller::Cpu(513), Controller::Io(5,0xfec00000,24)]);
}

#[test]
fn malformed_madt() {
    for pair in [[0,0], [1,2], [9,15], [88,1], [88,3]] {
        assert!(records(46, |i| pair[i-44], |_| panic!()).is_err());
    }
    for n in [43,45] { assert!(records(n, |_| panic!(), |_| panic!()).is_err()); }
}
