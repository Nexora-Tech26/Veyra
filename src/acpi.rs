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
    pub madt_count: usize,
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
                b"APIC" => { result.madt = child; result.madt_count += 1; },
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

// Strict processor census for transition policy: unlike the diagnostic
// MADT reader, retain disabled and online-capable processors as well.
fn all_cpu_records(len:usize,byte:impl Fn(usize)->u8,mut emit:impl FnMut(u8,u32,u32,u32))
    ->Result<usize,&'static str>{
    records(len,&byte, |_| {})?;
    let word=|p:usize|u32::from_le_bytes(core::array::from_fn(|i|byte(p+i)));
    let mut p=44;
    let mut n=0;
    while p<len{
        let kind=byte(p);let size=byte(p+1) as usize;
        match kind{
            0 if size==8=>{emit(kind,u32::from(byte(p+2)),u32::from(byte(p+3)),word(p+4));n+=1;}
            9 if size==16&&byte(p+2)==0&&byte(p+3)==0=>{emit(kind,word(p+12),word(p+4),word(p+8));n+=1;}
            // Recognized x86 non-processor records. Unknown/foreign record
            // types block the single-CPU proof, not ordinary diagnostics.
            1|2|3|4|5|10=>{},
            _=>return Err("unsupported topology record"),
        }
        if n>256{return Err("CPU inventory capacity");}
        p+=size;
    }
    Ok(n)
}
pub unsafe fn madt_cpu_records(addr:u64,map:&[u8],stride:usize,emit:impl FnMut(u8,u32,u32,u32))
    ->Result<usize,&'static str>{
    let get=|i:usize|core::ptr::read_volatile((addr+i as u64)as *const u8);
    let (tag,len)=header(extent(addr,map,stride)?,get)?;
    if tag!=*b"APIC"{return Err("signature");}
    all_cpu_records(len,get,|_,_,_,_|{})?;
    all_cpu_records(len,get,emit)
}
#[test]
fn all_cpu_flags_and_full_id(){
    let mut b=vec![0;44];
    b.extend([0,8,7,3,0,0,0,0,0,8,9,4,2,0,0,0]);
    b.extend([9,16,0,0,1,2,0,0,1,0,0,0,42,0,0,0]);
    let mut got=Vec::new();
    assert_eq!(all_cpu_records(b.len(),|i|b[i],|k,u,id,f|got.push((k,u,id,f))),Ok(3));
    assert_eq!(got,[(0,7,3,0),(0,9,4,2),(9,42,513,1)]);
}
#[test]
fn strict_cpu_shapes(){
    for record in [vec![0,9,0,0,1,0,0,0,0],vec![9,16,1,0,1,0,0,0,1,0,0,0,1,0,0,0],vec![7,2],vec![77,2]]{
        let mut b=vec![0;44];b.extend(record);
        assert!(all_cpu_records(b.len(),|i|b[i],|_,_,_,_|panic!()).is_err());
    }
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

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Register {
    pub space: u8,
    pub bits: u8,
    pub offset: u8,
    pub address: u64,
}

#[derive(Debug)]
pub struct Power {
    pub flags: u32,
    pub sci: u16,
    pub controls: [Register; 2],
    pub reset: Option<(Register, u8)>,
}

fn power(len: usize, get: impl Fn(usize) -> u8) -> Result<Power, &'static str> {
    if len < 116 { return Err("short FADT"); }
    let word = |p: usize| u32::from_le_bytes(core::array::from_fn(|i| get(p+i)));
    let gas = |p: usize| {
        if len < p+12 { return Register::default(); }
        Register {
            space: get(p), bits: get(p+1), offset: get(p+2),
            address: u64::from_le_bytes(core::array::from_fn(|i| get(p+4+i))),
        }
    };
    let flags = word(112);
    let controls = if flags & (1 << 20) != 0 {
        [gas(244), gas(256)] // hardware-reduced sleep control and status
    } else {
        core::array::from_fn(|i| {
            let extended = gas(172 + 12*i);
            if extended.address != 0 { return extended; }
            Register { space: 1, bits: get(89).saturating_mul(8), offset: 0,
                       address: word(64 + 4*i) as u64 }
        })
    };
    let reset = if flags & (1 << 10) != 0 {
        if len < 129 { return Err("short reset data"); }
        let reg = gas(116);
        if reg.address == 0 || reg.bits != 8 || reg.offset != 0 {
            return Err("invalid reset descriptor");
        }
        Some((reg, get(128)))
    } else { None };
    Ok(Power { flags, sci: u16::from_le_bytes([get(46),get(47)]), controls, reset })
}

// Inspect descriptors only. No port or MMIO access.
pub unsafe fn fadt(addr: u64, map: &[u8], stride: usize) -> Result<Power, &'static str> {
    let get = |i: usize| core::ptr::read_volatile((addr + i as u64) as *const u8);
    let (tag, len) = header(extent(addr, map, stride)?, get)?;
    if tag != *b"FACP" { return Err("signature"); }
    power(len, get)
}

#[test]
fn legacy_extended_and_reduced_power() {
    let mut b = [0u8; 268];
    b[64] = 4;
    b[89] = 2;
    assert!(power(115, |_| panic!()).is_err());
    let p = power(116, |i| b[..116][i]).unwrap();
    assert_eq!((p.controls[0].address, p.controls[0].bits), (4,16));
    assert!(p.reset.is_none());
    b[176] = 8;
    b[113] = 4;
    assert!(power(128, |i| b[..128][i]).is_err());
    assert!(power(129, |i| b[i]).is_err());
    b[116] = 1;
    b[117] = 8;
    b[120] = 0xf9;
    b[121] = 0x0c;
    b[128] = 6;
    let p = power(184, |i| b[..184][i]).unwrap();
    assert_eq!(p.controls[0].address, 8);
    let (r, v) = p.reset.unwrap();
    assert_eq!((r.address, v), (0xcf9,6));
    b[114] = 16;
    b[248] = 12;
    b[260] = 13;
    let p = power(b.len(), |i| b[i]).unwrap();
    assert_eq!(p.controls.map(|r| r.address), [12,13]);
}

#[derive(Debug)]
pub struct Hpet {
    pub base: u64,
    pub number: u8,
    pub timers: u8,
    pub bits: u8,
    pub vendor: u16,
    pub legacy: bool,
    pub min_tick: u16,
}

fn timer(len: usize, get: impl Fn(usize) -> u8) -> Result<Hpet, &'static str> {
    if len < 56 { return Err("short HPET"); }
    let id = u32::from_le_bytes(core::array::from_fn(|i| get(36+i)));
    if get(40) != 0 || get(42) != 0 { return Err("unsupported HPET address space or offset"); }
    let base = u64::from_le_bytes(core::array::from_fn(|i| get(44+i)));
    if base == 0 || base & 1023 != 0 { return Err("invalid HPET base"); }
    Ok(Hpet {
        base, number: get(52), timers: ((id >> 8) & 31) as u8 + 1,
        bits: if id & (1 << 13) != 0 { 64 } else { 32 },
        vendor: (id >> 16) as u16, legacy: id & (1 << 15) != 0,
        min_tick: u16::from_le_bytes([get(53), get(54)]),
    })
}

// Only the ACPI description is read. The MMIO base is not dereferenced.
pub unsafe fn hpet(addr: u64, map: &[u8], stride: usize) -> Result<Hpet, &'static str> {
    let get = |i: usize| core::ptr::read_volatile((addr + i as u64) as *const u8);
    let (tag, len) = header(extent(addr, map, stride)?, get)?;
    if tag != *b"HPET" { return Err("signature"); }
    timer(len, get)
}

#[test]
fn hpet_fields_and_bounds() {
    assert!(timer(55, |_| panic!()).is_err());
    let mut b = [0u8; 56];
    assert!(timer(56, |i| b[i]).is_err());
    b[44..52].copy_from_slice(&0x1_fed00000u64.to_le_bytes());
    assert_eq!(timer(56, |i| b[i]).unwrap().bits, 32);
    b[36..40].copy_from_slice(&0x8086_a201u32.to_le_bytes());
    b[52..55].copy_from_slice(&[2, 1, 2]);
    let h = timer(56, |i| b[i]).unwrap();
    assert_eq!((h.base, h.number, h.timers, h.bits), (0x1_fed00000, 2, 3, 64));
    assert_eq!((h.vendor, h.legacy, h.min_tick), (0x8086, true, 513));
    for field in [40, 42, 44] {
        b[field] = 1;
        assert!(timer(56, |i| b[i]).is_err());
        b[field] = 0;
    }
}

fn sm_entry(kind: u8, b: &[u8]) -> Result<(u8,u8,u64,usize), &'static str> {
    let (major, minor, addr, size) = match kind {
        3 if b.len() >= 24 && &b[..5] == b"_SM3_" && b[6] as usize == b.len() =>
            (b[7], b[8], u64::from_le_bytes(b[16..24].try_into().unwrap()),
             u32::from_le_bytes(b[12..16].try_into().unwrap()) as usize),
        2 if b.len() >= 31 && &b[..4] == b"_SM_" && b[5] as usize == b.len()
            && &b[16..21] == b"_DMI_" && checksum(&b[16..31]) =>
            (b[6], b[7], u32::from_le_bytes(b[24..28].try_into().unwrap()) as u64,
             u16::from_le_bytes(b[22..24].try_into().unwrap()) as usize),
        _ => return Err("invalid entry"),
    };
    if !checksum(b) || major < kind || addr == 0 || size < 6 { return Err("invalid metadata"); }
    Ok((major, minor, addr, size))
}

fn sm_field(record: u8, field: usize, limit: usize, get: impl Fn(usize)->u8, out: &mut [u8;64]) -> Result<usize,&'static str> {
    let mut p = 0;
    while p + 4 <= limit {
        let kind = get(p);
        let len = get(p+1) as usize;
        if len < 4 || p + len + 2 > limit { return Err("record bounds"); }
        if kind == 127 { break; }
        let start = p + len;
        let mut end = start;
        while end+1 < limit && (get(end) != 0 || get(end+1) != 0) { end += 1; }
        if end+1 >= limit { return Err("unterminated strings"); }
        if kind == record {
            if field >= len || len < 8 { return Err("short system record"); }
            let target = get(p+field) as usize;
            if target == 0 { return Err("unspecified field"); }
            let (mut index, mut n) = (1,0);
            for i in start..end {
                let c = get(i);
                if c == 0 { index += 1; }
                else if index == target && n < out.len() {
                    out[n] = if (32..=126).contains(&c) { c } else { b'?' };
                    n += 1;
                }
            }
            return if n > 0 { Ok(n) } else { Err("missing string") };
        }
        p = end+2;
    }
    Err("record absent")
}

// Only follow bounded pointers in the inherited firmware memory map.
#[derive(Clone, Copy)]
pub enum Identity { System, BoardMaker, BoardModel, BoardVersion }

unsafe fn sm_range(entry: (u8,u64), map: &[u8], stride: usize)
    -> Result<(u8,u8,u64,usize), &'static str> {
    let (kind, base) = entry;
    let available = extent(base,map,stride)?;
    if available < 7 { return Err("short entry"); }
    let read = |addr: u64, i: usize| core::ptr::read_volatile((addr+i as u64) as *const u8);
    let len = read(base, if kind == 3 {6} else {5}) as usize;
    let mut buf = [0; 64];
    if len > available.min(buf.len()) { return Err("entry bounds"); }
    for i in 0..len { buf[i] = read(base,i); }
    let (major,minor,addr,size) = sm_entry(kind,&buf[..len])?;
    let limit = extent(addr,map,stride)?.min(size).min(1024*1024);
    Ok((major,minor,addr,limit))
}

pub unsafe fn smbios<'a>(identity: Identity, entry: (u8,u64), map: &[u8], stride: usize, out: &'a mut [u8;64])
    -> Result<(u8,u8,&'a str), &'static str> {
    let (major,minor,addr,limit) = sm_range(entry,map,stride)?;
    let read = |addr: u64, i: usize| core::ptr::read_volatile((addr+i as u64) as *const u8);
    let (record, field) = match identity {
        Identity::System => (1,4),
        Identity::BoardMaker => (2,4),
        Identity::BoardModel => (2,5),
        Identity::BoardVersion => (2,6),
    };
    let n = sm_field(record, field, limit, |i| read(addr,i), out)?;
    Ok((major,minor,core::str::from_utf8(&out[..n]).unwrap()))
}

#[test]
fn smbios_records() {
    let data = b"\x00\x04\0\0\0\0\x01\x08\0\0\x02\0\0\0first\0Test\nPC\0\0";
    let mut out = [0;64];
    for n in 0..data.len() {
        assert!(sm_field(1,4,n, |i| data[..n][i], &mut out).is_err());
    }
    let n = sm_field(1,4,data.len(), |i| data[i], &mut out).unwrap();
    assert_eq!(&out[..n], b"Test?PC");
    let mut b = [0u8;24];
    b[..5].copy_from_slice(b"_SM3_");
    b[6]=24; b[7]=3; b[12]=64; b[18]=1;
    b[5]=b.iter().fold(0u8, |a,x| a.wrapping_sub(*x));
    assert_eq!(sm_entry(3,&b),Ok((3,0,65536,64)));
    b[8]^=1;
    assert!(sm_entry(3,&b).is_err());
}

#[test]
fn baseboard_fields() {
    let b = b"\x01\x08\0\0\x01\0\0\0System\0\0\x02\x08\0\0\x02\x01\x03\0Model\0Maker\0RevA\0\0";
    let mut out = [0;64];
    for (field, expected) in [(4,"Maker"),(5,"Model"),(6,"RevA")] {
        let n = sm_field(2,field,b.len(),|i| b[i],&mut out).unwrap();
        assert_eq!(&out[..n], expected.as_bytes());
    }
    assert!(sm_field(2,7,b.len(),|i| b[i],&mut out).is_err());
    assert!(sm_field(2,4,b.len()-1,|i| b[i],&mut out).is_err());
    assert!(sm_field(2,4,16,|i| b[i],&mut out).is_err());
}

#[derive(Debug,PartialEq)]
pub struct Dimm {
    pub array: u16,
    pub kib: Option<u64>,
    pub kind: &'static str,
    pub speed: Option<u32>,
}

fn dimm(b: &[u8]) -> Result<Dimm, &'static str> {
    if b.len() < 21 { return Err("short Type 17"); }
    let kind = match b[18] {
        18 => "DDR", 19 => "DDR2", 24 => "DDR3", 26 => "DDR4",
        27 => "LPDDR", 28 => "LPDDR2", 29 => "LPDDR3", 30 => "LPDDR4",
        34 => "DDR5", 35 => "LPDDR5", 3 => "DRAM", 2 => "unknown", _ => "other",
    };
    let kib = match u16::from_le_bytes([b[12],b[13]]) {
        0xffff => None,
        0x7fff => {
            let ext = b.get(28..32).ok_or("missing extended size")?;
            Some((u32::from_le_bytes(ext.try_into().unwrap()) & 0x7fff_ffff) as u64 * 1024)
        }
        n if n & 0x8000 != 0 => Some((n & 0x7fff) as u64),
        n => Some(n as u64 * 1024),
    };
    let speed = b.get(21..23).and_then(|v| match u16::from_le_bytes([v[0],v[1]]) {
        0 => None,
        0xffff => b.get(84..88).map(|v| u32::from_le_bytes(v.try_into().unwrap()) & 0x7fff_ffff).filter(|v| *v != 0),
        n => Some(n as u32),
    });
    Ok(Dimm { array: u16::from_le_bytes([b[4],b[5]]), kib, kind, speed })
}

fn memory_records<T>(kind_id: u8, decode: fn(&[u8])->Result<T,&'static str>,
    limit: usize, get: impl Fn(usize)->u8, mut emit: impl FnMut(usize,T))
    -> Result<usize,&'static str> {
    let (mut p,mut count) = (0,0);
    while p+4 <= limit {
        let kind = get(p);
        let len = get(p+1) as usize;
        if len < 4 || p+len+2 > limit { return Err("device bounds"); }
        let mut end = p+len;
        while end+1 < limit && (get(end)!=0 || get(end+1)!=0) { end+=1; }
        if end+1 >= limit { return Err("device strings"); }
        if kind == 127 { break; }
        if kind == kind_id {
            let mut buf = [0;88];
            let n = len.min(buf.len());
            for i in 0..n { buf[i]=get(p+i); }
            emit(count,decode(&buf[..n])?);
            count+=1;
        }
        p=end+2;
    }
    Ok(count)
}

fn devices(limit: usize, get: impl Fn(usize)->u8, emit: impl FnMut(usize,Dimm))
    -> Result<usize,&'static str> {
    memory_records(17,dimm,limit,get,emit)
}

pub unsafe fn ram(entry: (u8,u64), map: &[u8], stride: usize, emit: impl FnMut(usize,Dimm))
    -> Result<usize,&'static str> {
    let (_,_,addr,limit) = sm_range(entry,map,stride)?;
    devices(limit, |i| core::ptr::read_volatile((addr+i as u64) as *const u8),emit)
}

#[test]
fn ram_devices() {
    let mut b = [0u8;88];
    b[0]=17; b[1]=88; b[18]=34;
    b[12..14].copy_from_slice(&0x7fffu16.to_le_bytes());
    assert!(dimm(&b[..23]).is_err());
    b[28..32].copy_from_slice(&65536u32.to_le_bytes());
    b[21..23].fill(255);
    b[84..88].copy_from_slice(&70000u32.to_le_bytes());
    assert_eq!(dimm(&b).unwrap(),Dimm{array:0,kib:Some(67108864),kind:"DDR5",speed:Some(70000)});
    let mut data=b.to_vec();
    data.extend([0,0]);
    b[12..14].copy_from_slice(&0x8100u16.to_le_bytes());
    data.extend(b); data.extend([0,0]);
    let mut sizes=Vec::new();
    assert_eq!(devices(data.len(),|i|data[i],|_,d|sizes.push(d.kib)),Ok(2));
    assert_eq!(sizes,[Some(67108864),Some(256)]);
    assert!(devices(data.len()-1,|i|data[i],|_,_|{}).is_err());
    b[12..14].fill(255);
    assert_eq!(dimm(&b).unwrap().kib,None);
    b[12..14].fill(0);
    assert_eq!(dimm(&b).unwrap().kib,Some(0));
}

#[derive(Debug,PartialEq)]
pub struct MemoryArray {
    pub handle: u16,
    pub usage: u8,
    pub bytes: u64,
    pub slots: u16,
    pub correction: &'static str,
}

fn memory_array(b: &[u8]) -> Result<MemoryArray,&'static str> {
    if b.len() < 15 { return Err("short Type 16"); }
    let kib = u32::from_le_bytes(b[7..11].try_into().unwrap());
    let bytes = if kib == 0x8000_0000 {
        let extended = b.get(15..23).ok_or("missing extended array capacity")?;
        u64::from_le_bytes(extended.try_into().unwrap())
    } else { u64::from(kib) * 1024 };
    let correction = match b[6] {
        1 => "other", 2 => "unknown", 3 => "none", 4 => "parity",
        5 => "single-bit-ECC", 6 => "multi-bit-ECC", 7 => "CRC", _ => "reserved",
    };
    Ok(MemoryArray {
        handle: u16::from_le_bytes([b[2],b[3]]), usage: b[5], bytes,
        slots: u16::from_le_bytes([b[13],b[14]]), correction,
    })
}

pub unsafe fn arrays(entry: (u8,u64), map: &[u8], stride: usize, emit: impl FnMut(usize,MemoryArray))
    -> Result<usize,&'static str> {
    let (_,_,addr,limit) = sm_range(entry,map,stride)?;
    memory_records(16,memory_array,limit,|i| core::ptr::read_volatile((addr+i as u64) as *const u8),emit)
}

#[test]
fn memory_array_limits() {
    let mut b = [0u8;23];
    b[0]=16; b[1]=23; b[5]=3; b[6]=5; b[13]=4;
    b[7..11].copy_from_slice(&0x4000000u32.to_le_bytes());
    assert!(memory_array(&b[..14]).is_err());
    let a = memory_array(&b[..15]).unwrap();
    assert_eq!((a.bytes,a.slots,a.correction),(64u64<<30,4,"single-bit-ECC"));
    b[7..11].copy_from_slice(&0x80000000u32.to_le_bytes());
    assert!(memory_array(&b[..22]).is_err());
    b[15..23].copy_from_slice(&(4u64<<40).to_le_bytes());
    b[6]=6;
    let a = memory_array(&b).unwrap();
    assert_eq!((a.bytes,a.correction),(4u64<<40,"multi-bit-ECC"));
    let mut data = vec![17,4,0,0,0,0];
    for mode in [2,3] {
        b[6]=mode;
        data.extend(b);
        data.extend([0,0]);
    }
    let mut modes=Vec::new();
    assert_eq!(memory_records(16,memory_array,data.len(),|i| data[i],|_,a|modes.push(a.correction)),Ok(2));
    assert_eq!(modes,["unknown","none"]);
}

#[derive(Default)]
pub struct Group {
    pub handle: u16,
    pub slots: usize,
    pub used: usize,
    pub empty: usize,
    pub unknown: usize,
    pub kib: u64,
    limit: u64,
    system: bool,
}

impl Group {
    pub fn status(&self) -> &'static str {
        let records = self.used + self.empty;
        if records > self.slots || (self.limit != 0 && self.kib > self.limit / 1024) {
            "conflict"
        } else if records < self.slots || self.unknown > 0 || self.limit == 0 {
            "incomplete"
        } else { "ok" }
    }
}

#[derive(Default)]
pub struct Topology {
    groups: [Group; 32],
    count: usize,
    pub invalid: bool,
}

impl Topology {
    pub fn groups(&self) -> &[Group] { &self.groups[..self.count] }

    pub fn add(&mut self, a: &MemoryArray) {
        if self.count == self.groups.len() || self.groups().iter().any(|g| g.handle == a.handle) {
            self.invalid = true;
            return;
        }
        self.groups[self.count] = Group { handle: a.handle, slots: a.slots as usize,
            limit: a.bytes, system: a.usage == 3, ..Group::default() };
        self.count += 1;
    }

    pub fn link(&mut self, handle: u16, kib: Option<u64>) {
        let Some(g) = self.groups[..self.count].iter_mut().find(|g| g.handle == handle) else {
            self.invalid = true;
            return;
        };
        if kib == Some(0) { g.empty += 1; return; }
        g.used += 1;
        if let Some(size) = kib { g.kib += size; } else { g.unknown += 1; }
    }

    pub fn total(&self) -> Option<u64> {
        if self.invalid { return None; }
        let mut total = None;
        for g in self.groups().iter().filter(|g| g.system) {
            if g.status() != "ok" { return None; }
            total = Some(total.unwrap_or(0u64).checked_add(g.kib)?);
        }
        total
    }
}

#[test]
fn topology_handles_gaps_and_conflicts() {
    let mut t = Topology::default();
    let mut a = MemoryArray { handle: 9, usage: 3, bytes: 4096, slots: 2, correction: "none" };
    t.add(&a);
    a.handle = 5;
    t.add(&a);
    t.link(5,Some(3));
    t.link(9,Some(0));
    assert_eq!(t.total(),None);
    t.link(9,Some(4));
    t.link(5,Some(1));
    assert_eq!(t.total(),Some(8));
    assert_eq!(t.groups()[0].empty,1);
    t.link(5, Some(0));
    assert_eq!(t.groups()[1].status(),"conflict");
    assert_eq!(t.total(),None);
    let mut other = Topology::default();
    other.add(&a);
    other.link(5,None);
    other.link(5,Some(0));
    assert_eq!(other.groups()[0].status(),"incomplete");
    assert_eq!(other.groups()[0].used,1);
    other.link(99,Some(2));
    assert!(other.invalid);
    let mut over = Topology::default();
    over.add(&a);
    over.link(5,Some(5));
    assert_eq!(over.groups()[0].status(),"conflict");
    over.add(&a);
    assert!(over.invalid);
}

#[derive(Debug)]
pub struct Processor {
    pub cores: Option<u16>,
    pub threads: Option<u16>,
    pub current: Option<u16>,
    pub maximum: Option<u16>,
}

fn processor(b: &[u8]) -> Result<Processor, &'static str> {
    if b.len() < 26 { return Err("short processor record"); }
    let word = |p: usize| b.get(p..p+2).map(|v| u16::from_le_bytes([v[0],v[1]])).filter(|n| *n != 0);
    let count = |p: usize, ext| match b.get(p).copied() {
        Some(255) => word(ext),
        Some(n) if n != 0 => Some(u16::from(n)),
        _ => None,
    };
    Ok(Processor { cores: count(35,42), threads: count(37,46),
        current: word(22), maximum: word(20) })
}

fn cpu_records(limit: usize, get: impl Fn(usize)->u8,
    mut emit: impl FnMut(usize,&str,&str,Processor)) -> Result<usize,&'static str> {
    let (mut p,mut count) = (0,0);
    while p+4 <= limit {
        let kind = get(p);
        let len = get(p+1) as usize;
        if len < 4 || p+len+2 > limit { return Err("CPU record bounds"); }
        if kind == 127 { break; }
        let mut end = p+len;
        while end+1 < limit && (get(end)!=0 || get(end+1)!=0) { end+=1; }
        if end+1 >= limit { return Err("CPU strings"); }
        if kind == 4 {
            if len < 26 { return Err("short CPU record"); }
            if get(p+24) & 0x40 != 0 {
                let mut b = [0;48];
                let n = len.min(b.len());
                for i in 0..n { b[i] = get(p+i); }
                let cpu = processor(&b[..n])?;
                let label = |field, out: &mut [u8;64]| {
                    sm_field(4,field,end+2-p,|i| get(p+i),out).unwrap_or(0)
                };
                let (mut maker,mut model) = ([0;64],[0;64]);
                let m = label(7,&mut maker);
                let v = label(16,&mut model);
                emit(count, core::str::from_utf8(&maker[..m]).unwrap(),
                    core::str::from_utf8(&model[..v]).unwrap(),cpu);
                count+=1;
            }
        }
        p=end+2;
    }
    Ok(count)
}

pub unsafe fn processors(entry: (u8,u64), map: &[u8], stride: usize,
    emit: impl FnMut(usize,&str,&str,Processor)) -> Result<usize,&'static str> {
    let (_,_,addr,limit) = sm_range(entry,map,stride)?;
    cpu_records(limit, |i| core::ptr::read_volatile((addr+i as u64) as *const u8),emit)
}

#[test]
fn processor_fields() {
    let mut b = [0u8;48];
    assert!(processor(&b[..25]).is_err());
    assert_eq!(processor(&b[..26]).unwrap().cores,None);
    b[0]=4; b[1]=48; b[7]=1; b[16]=2;
    b[20..22].copy_from_slice(&4500u16.to_le_bytes());
    b[22..24].copy_from_slice(&3000u16.to_le_bytes());
    b[35]=255; b[37]=255; b[43]=1; b[47]=2;
    let mut data = b.to_vec();
    data.extend([0,0]);
    b[24]=64;
    data.extend(b);
    data.extend_from_slice(b"Maker\0Model\0\0");
    let result = cpu_records(data.len(), |i| data[i], |_,m,v,c| {
        assert_eq!((m,v),("Maker","Model"));
        assert_eq!((c.cores,c.threads),(Some(256),Some(512)));
        assert_eq!((c.current,c.maximum),(Some(3000),Some(4500)));
    });
    assert_eq!(result,Ok(1));
    assert!(cpu_records(data.len()-1, |i| data[i], |_,_,_,_|{}).is_err());
}

pub struct Bios {
    pub vendor: [u8; 64],
    pub version: [u8; 64],
    pub date: [u8; 64],
    pub pci: Option<bool>,
    pub acpi: Option<bool>,
    pub uefi: Option<bool>,
}

impl Bios {
    pub fn label(bytes: &[u8; 64]) -> &str {
        let n = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        if n == 0 { return "unknown"; }
        core::str::from_utf8(&bytes[..n]).unwrap_or("unknown")
    }
}

fn bios_record(limit: usize, get: impl Fn(usize) -> u8) -> Result<Bios, &'static str> {
    let mut p = 0;
    while p + 4 <= limit {
        let kind = get(p);
        if kind == 127 { break; }
        let len = get(p+1) as usize;
        if len < 4 || p + len + 2 > limit { return Err("BIOS bounds"); }
        let mut end = p + len;
        while end + 1 < limit && (get(end) != 0 || get(end+1) != 0) { end += 1; }
        if end + 1 >= limit { return Err("BIOS strings"); }
        if kind == 0 {
            if len < 18 { return Err("short Type 0"); }
            let label = |field| {
                let mut buf = [0; 64];
                if get(p+field) != 0 {
                    sm_field(0,field,end+2-p,|i| get(p+i),&mut buf)?;
                }
                Ok::<_, &'static str>(buf)
            };
            // Bit 3 means the firmware does not report BIOS characteristics.
            let flags = get(p+10);
            let known = flags & 8 == 0;
            return Ok(Bios {
                vendor: label(4)?, version: label(5)?, date: label(8)?,
                pci: known.then_some(flags & 128 != 0),
                acpi: (known && len >= 19).then(|| get(p+18) & 1 != 0),
                uefi: (known && len >= 20).then(|| get(p+19) & 8 != 0),
            });
        }
        p = end + 2;
    }
    Err("Type 0 absent")
}

pub unsafe fn bios(entry: (u8,u64), map: &[u8], stride: usize) -> Result<Bios,&'static str> {
    let (_,_,addr,limit) = sm_range(entry,map,stride)?;
    bios_record(limit, |i| core::ptr::read_volatile((addr+i as u64) as *const u8))
}

#[test]
fn bios_strings_and_capabilities() {
    let mut b = vec![0u8;20];
    b[1]=20; b[4]=2; b[5]=1; b[8]=3; b[10]=128; b[18]=1; b[19]=8;
    b.extend_from_slice(b"v7\0Maker\0" );
    b.extend_from_slice(b"12/31/2026\0\0");
    for n in 0..b.len() { assert!(bios_record(n, |i| b[..n][i]).is_err()); }
    let fw = bios_record(b.len(), |i| b[i]).unwrap();
    assert_eq!(Bios::label(&fw.vendor),"Maker");
    assert_eq!(Bios::label(&fw.version),"v7");
    assert_eq!(Bios::label(&fw.date),"12/31/2026");
    assert_eq!((fw.pci,fw.acpi,fw.uefi),(Some(true),Some(true),Some(true)));
    b[4]=9;
    assert!(bios_record(b.len(), |i| b[i]).is_err());
    b[4]=0; b[10]=8;
    let old = bios_record(b.len(), |i| b[i]).unwrap();
    assert_eq!(Bios::label(&old.vendor),"unknown");
    assert_eq!((old.pci,old.acpi,old.uefi),(None,None,None));
    let mut short = [0u8;20];
    short[1]=18;
    let minimal = bios_record(20,|i| short[i]).unwrap();
    assert_eq!((minimal.pci,minimal.acpi,minimal.uefi),(Some(false),None,None));
}
