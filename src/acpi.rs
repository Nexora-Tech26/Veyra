//! RSDP discovery. Root addresses are reported but not followed.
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
pub unsafe fn inspect(addr: u64, map: &[u8], stride: usize) -> Result<Roots, &'static str> {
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
