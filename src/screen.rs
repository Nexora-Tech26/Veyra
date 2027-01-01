use core::{
    fmt::{self, Write},
    ptr,
};

// 21 glyphs fit in either column at every supported scale.
#[derive(Default)]
pub struct Label {
    bytes: [u8; 21],
    len: usize,
}

impl Label {
    pub fn set(&mut self, value: &str) {
        let v = value.trim();
        self.len = v.len().min(21);
        self.bytes[..self.len].copy_from_slice(&v.as_bytes()[..self.len]);
        for b in &mut self.bytes[..self.len] {
            if !(32..=126).contains(b) { *b = b'?'; }
        }
        if v.len() > 21 { self.bytes[18..].copy_from_slice(b"..."); }
    }

    pub fn value(&self) -> &str {
        if self.len == 0 { return "Not reported"; }
        core::str::from_utf8(&self.bytes[..self.len]).unwrap()
    }
}

#[derive(Default)]
pub struct Hardware {
    pub cpu: Label,
    pub board: Label,
    pub maker: Label,
    pub bios: Label,
    pub date: Label,
    pub cores: Option<u16>,
    pub threads: Option<u16>,
    pub kib: Option<u64>,
    pub speed: Option<u32>,
}

// The report is populated from actual completed boot checks, not cosmetic
// progress. A completed boot may still be degraded (e.g. serial-only).
#[derive(Default)]
pub struct BootSummary {
    pub completed: usize,
    pub mapped: u8,
    pub pic_masked: bool,
    pub display: bool,
    pub memory_ok: bool,
    pub exit_attempt: u32,
    pub free_pages: u64,
}

impl BootSummary {
    pub fn status(&self) -> &'static str {
        if self.completed != 7 { "initializing" }
        else if self.mapped == 2 && self.pic_masked && self.display && self.memory_ok
            && (1..=3).contains(&self.exit_attempt) { "ready" }
        else { "degraded" }
    }
}

#[test]
fn boot_summary_reports_degraded_checks() {
    let mut report = BootSummary {
        completed: 6, mapped: 2, pic_masked: true, display: true,
        memory_ok: true, exit_attempt: 1, free_pages: 17,
    };
    assert_eq!(report.status(),"initializing");
    report.completed = 7;
    assert_eq!(report.status(),"ready");
    for attempt in [2,3] {
        report.exit_attempt = attempt;
        assert_eq!(report.status(),"ready");
    }
    report.exit_attempt = 0;
    assert_eq!(report.status(),"degraded");
    report.exit_attempt = 1;
    report.mapped = 1;
    assert_eq!(report.status(),"degraded");
    report.mapped = 2;
    report.pic_masked = false;
    assert_eq!(report.status(),"degraded");
    report.pic_masked = true;
    report.display = false;
    assert_eq!(report.status(),"degraded");
    report.display = true;
    report.memory_ok = false;
    assert_eq!(report.status(),"degraded");
}

#[test]
fn hardware_fields_fit() {
    let mut l = Label::default();
    assert_eq!(l.value(),"Not reported");
    l.set("012345678901234567890123");
    assert_eq!(l.value(),"012345678901234567...");
    l.set(" A\\B ");
    assert_eq!(l.value(),"A\\B");
    l.set("A\nB");
    assert_eq!(l.value(),"A?B");
}

#[repr(C)]
struct Mode {
    max: u32,
    current: u32,
    info: *const Info,
    info_size: usize,
    base: u64,
    size: usize,
}
#[repr(C)]
struct Info {
    version: u32,
    width: u32,
    height: u32,
    format: u32,
    masks: [u32; 4],
    stride: u32,
}
#[repr(C)]
struct Gop {
    methods: [usize; 3],
    mode: *const Mode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Screen {
    base: usize,
    aperture_bytes: usize,
    stride: usize,
    w: usize,
    h: usize,
    pixels: Pixels,
}

pub unsafe fn locate(services: *const usize) -> Option<Screen> {
    // EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID, little-endian on AMD64.
    let guid = [0x9042a9deu32, 0x4a3823dc, 0xde7afb96, 0x6a5180d0];
    type Locate = unsafe extern "efiapi" fn(*const u32, usize, *mut *const Gop) -> usize;
    let locate: Locate = core::mem::transmute(*services.add(320 / 8));
    let mut gop = ptr::null();
    if locate(guid.as_ptr(), 0, &mut gop) != 0 {
        return None;
    }
    let mode = (*gop.as_ref()?).mode.as_ref()?;
    if mode.info_size < core::mem::size_of::<Info>() {
        return None;
    }
    let i = mode.info.as_ref()?;
    if mode.current >= mode.max || i.version != 0 {
        return None;
    }
    Screen::from_mode(mode.base as usize, mode.size, i)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Pixels {
    masks: [u32; 3],
    bytes: usize,
    label: &'static str,
}
impl Pixels {
    fn parse(i: &Info) -> Option<Self> {
        let (masks, bytes, label) = match i.format {
            0 => ([255, 65280, 16711680], 4, "RGBX"),
            1 => ([16711680, 65280, 255], 4, "BGRX"),
            2 => {
                let [r, g, b, reserved] = i.masks;
                let mut used = reserved;
                for m in [r, g, b] {
                    if m == 0 || used & m != 0 {
                        return None;
                    }
                    let bits = m >> m.trailing_zeros();
                    if bits & bits.wrapping_add(1) != 0 {
                        return None;
                    }
                    used |= m;
                }
                match used {
                    0xffff => ([r, g, b], 2, "MASK16"),
                    0xffffffff => ([r, g, b], 4, "MASK32"),
                    _ => return None,
                }
            }
            _ => return None,
        };
        Some(Self {
            masks,
            bytes,
            label,
        })
    }
    fn encode(self, c: u32) -> u32 {
        let mut word = 0;
        for (m, shift) in self.masks.into_iter().zip([16, 8, 0]) {
            let offset = m.trailing_zeros();
            let max = (m >> offset) as u64;
            let value = ((c >> shift) & 255) as u64;
            word |= (((value * max + 127) / 255) as u32) << offset;
        }
        word
    }
}

// Canonical little-endian framebuffer extension, independent of Rust layout.
pub const WIRE_BYTES: usize = 64;
#[derive(Debug, PartialEq, Eq)]
pub enum WireError { Layout, Protocol, Integrity, Range }

fn wire_checksum(data: &[u8]) -> u32 {
    data.iter().fold(0x811c9dc5u32, |v, &b| (v ^ b as u32).wrapping_mul(0x01000193))
}

const MINT: u32 = 0x57e6bf;
const WHITE: u32 = 0xf0f6ff;
const DIM: u32 = 0xa7bad4;
impl Screen {
    // Caller guarantees the aperture is mapped and writable for this screen's lifetime.
    unsafe fn from_mode(base: usize, size: usize, i: &Info) -> Option<Self> {
        let pixels = Pixels::parse(i)?;
        let (w, h, stride) = (i.width as usize, i.height as usize, i.stride as usize);
        let len = stride.checked_mul(h)?.checked_mul(pixels.bytes)?;
        if w < 320
            || h < 200
            || stride < w
            || len > size
            || len > isize::MAX as usize
            || base == 0
            || base % pixels.bytes != 0
            || base.checked_add(len).is_none()
            || base.checked_add(size).is_none()
        {
            return None;
        }
        Some(Self {
            base,
            aperture_bytes: size,
            stride,
            w,
            h,
            pixels,
        })
    }
    fn used_bytes(self) -> usize {
        // from_mode has already checked multiplication and aperture bounds.
        self.stride * self.h * self.pixels.bytes
    }

    // Retained native GOP capture; the wire still encodes used bytes only.
    pub fn aperture(self) -> (u64,u64,u64) {
        (self.base as u64,self.used_bytes() as u64,self.aperture_bytes as u64)
    }

    pub fn geometry(self) -> (usize,usize,usize,usize) {
        (self.w,self.h,self.stride,self.used_bytes())
    }

    pub fn encode_wire(display: Option<Self>) -> [u8;WIRE_BYTES] {
        let mut wire = [0;WIRE_BYTES];
        if let Some(s) = display {
            let format: u32 = match s.pixels.label {
                "RGBX" => 0, "BGRX" => 1, _ => 2,
            };
            for (offset,word) in [(0,1),(4,s.pixels.bytes as u32),
                (24,s.w as u32),(28,s.h as u32),(32,s.stride as u32),(36,format),
                (40,s.pixels.masks[0]),(44,s.pixels.masks[1]),(48,s.pixels.masks[2])] {
                wire[offset..offset+4].copy_from_slice(&word.to_le_bytes());
            }
            wire[8..16].copy_from_slice(&(s.base as u64).to_le_bytes());
            wire[16..24].copy_from_slice(&(s.used_bytes() as u64).to_le_bytes());
            let checksum = wire_checksum(&wire[..56]);
            wire[56..60].copy_from_slice(&checksum.to_le_bytes());
        }
        wire
    }

    // The trusted GOP capture still belongs to this image. Validate the range
    // against it before constructing a new Screen; never trust a wire pointer.
    pub fn decode_wire(wire: &[u8], trusted: Option<Self>) -> Result<Option<Self>,WireError> {
        if wire.len() != WIRE_BYTES { return Err(WireError::Layout); }
        let u32_at = |i| u32::from_le_bytes(wire[i..i+4].try_into().unwrap());
        let u64_at = |i| u64::from_le_bytes(wire[i..i+8].try_into().unwrap());
        if u32_at(0) == 0 {
            if wire.iter().any(|&v| v != 0) { return Err(WireError::Protocol); }
            return if trusted.is_none() { Ok(None) } else { Err(WireError::Range) };
        }
        if u32_at(0) != 1 || u32_at(52) != 0 || u32_at(60) != 0 {
            return Err(WireError::Protocol);
        }
        if wire_checksum(&wire[..56]) != u32_at(56) { return Err(WireError::Integrity); }
        let trusted = trusted.ok_or(WireError::Range)?;
        let base = usize::try_from(u64_at(8)).map_err(|_| WireError::Range)?;
        let len = usize::try_from(u64_at(16)).map_err(|_| WireError::Range)?;
        if base != trusted.base || len != trusted.used_bytes() { return Err(WireError::Range); }
        let bytes = u32_at(4);
        let full = match bytes { 2 => 0xffff, 4 => u32::MAX, _ => return Err(WireError::Protocol) };
        let masks = [u32_at(40),u32_at(44),u32_at(48)];
        if masks.iter().any(|&m| m & !full != 0) { return Err(WireError::Protocol); }
        let i = Info { version: 0, width: u32_at(24), height: u32_at(28),
            stride: u32_at(32), format: u32_at(36),
            masks: [masks[0],masks[1],masks[2],full & !(masks[0]|masks[1]|masks[2])] };
        // The lifetime/range guarantee is inherited from the validated capture.
        let s = unsafe { Self::from_mode(base,trusted.aperture_bytes,&i) }.ok_or(WireError::Layout)?;
        if s.pixels.bytes != bytes as usize || s.pixels.masks != masks || s.used_bytes() != len {
            return Err(WireError::Protocol);
        }
        if s != trusted { return Err(WireError::Range); }
        Ok(Some(s))
    }

    pub fn format(self) -> (&'static str, usize) {
        (self.pixels.label, self.stride)
    }
    fn rect(self, x: usize, y: usize, w: usize, h: usize, c: u32) {
        let color = self.pixels.encode(c);
        let right = x.saturating_add(w).min(self.w);
        let bottom = y.saturating_add(h).min(self.h);
        if x >= right || y >= bottom {
            return;
        }
        for row in y..bottom {
            for col in x..right {
                let index = row * self.stride + col;
                // Bounds follow from checked byte length, stride and clipped edges.
                unsafe {
                    if self.pixels.bytes == 2 {
                        (self.base as *mut u16)
                            .add(index)
                            .write_volatile(color as u16)
                    } else {
                        (self.base as *mut u32).add(index).write_volatile(color)
                    }
                }
            }
        }
    }
    fn disc(self, x: usize, y: usize, r: u16, c: u32) {
        let r = i64::from(r);
        for dy in -r..=r {
            let Some(row) = y.checked_add_signed(dy as isize) else {
                continue;
            };
            let mut dx = r;
            while dx * dx + dy * dy > r * r {
                dx -= 1;
            }
            let left = x.saturating_sub(dx as usize);
            let right = x.saturating_add(dx as usize).saturating_add(1);
            self.rect(left, row, right - left, 1, c);
        }
    }
    fn line(self, x: usize, y: usize, s: usize, c: u32, args: fmt::Arguments) {
        self.text(x, y, s, c, 1, args);
    }
    fn text(self, x: usize, y: usize, s: usize, c: u32, rows: usize, args: fmt::Arguments) {
        if s == 0 || s > self.w / 5 || s > self.h / 7 {
            return;
        }
        let cols = (self.w.saturating_sub(x) + s) / (6 * s);
        let rows = rows.min((self.h.saturating_sub(y) + 2 * s) / (9 * s));
        if cols == 0 || rows == 0 {
            return;
        }
        let _ = Text {
            screen: self,
            start: x,
            y,
            scale: s,
            color: c,
            col: 0,
            cols,
            rows,
        }
        .write_fmt(args);
    }
    // Shared layout: startup and final hardware report use identical anchors.
    fn boot_origin(self) -> (usize,usize,usize) {
        let s = (self.w / 320).min(self.h / 200).min(4);
        ((self.w - 288*s)/2,(self.h - 184*s)/2,s)
    }

    fn boot_header(self, status: &str) {
        let (x,y,s) = self.boot_origin();
        self.rect(x,y,288*s,28*s,0x17263b);
        self.line(x+6*s,y+3*s,2*s,WHITE,format_args!("Veyra"));
        self.line(x+6*s,y+19*s,s,DIM,format_args!("Velix / AMD64 UEFI / 00072"));
        let (bg,fg,label) = match status {
            "ready" => (0x203f39,MINT,"BOOT READY"),
            "degraded" => (0x493717,0xffcf78,"CHECK WARNINGS"),
            _ => (0x263e62,WHITE,"INITIALIZING"),
        };
        self.rect(x+180*s,y+4*s,102*s,18*s,bg);
        self.line(x+185*s,y+10*s,s,fg,format_args!("{}",label));
    }

    fn boot_stages(self, completed: usize) {
        let (x,y,s) = self.boot_origin();
        // These labels match init::ORDER: Faults, Platform, Map, Frames,
        // Heap, Verified, Display. Filled indicators mean checked stages.
        for (i,label) in ["IDT","CPU","MAP","PMM","HEAP","TEST","GOP"].into_iter().enumerate() {
            let px=x+(5+40*i)*s;
            let (bg,fg) = if i < completed { (0x203f39,MINT) } else { (0x263e62,DIM) };
            self.rect(px,y+32*s,38*s,16*s,bg);
            self.line(px+5*s,y+36*s,s,fg,format_args!("{}",label));
            self.rect(px,y+46*s,38*s,2*s,if i < completed { MINT } else { bg });
        }
        self.stage_bar(x,y+172*s,288*s,2*s,completed);
    }

    // Only the first frame clears the whole screen.
    pub fn draw_progress(self, completed: usize, label: &str) {
        let (x,y,s) = self.boot_origin();
        if completed == 0 { self.rect(0,0,self.w,self.h,0x0b1322); }
        self.boot_header("initializing");
        self.boot_stages(completed);
        self.rect(x,y+53*s,288*s,113*s,0x17263b);
        self.line(x+12*s,y+73*s,2*s,WHITE,format_args!("Starting Velix"));
        self.line(x+12*s,y+102*s,s,DIM,format_args!("{}",label));
        self.line(x+12*s,y+128*s,s,MINT,format_args!("{} of 7 stages checked",completed.min(7)));
        self.stage_bar(x+12*s,y+144*s,264*s,8*s,completed);
        self.rect(x,y+176*s,288*s,8*s,0x0b1322);
        self.line(x+6*s,y+176*s,s,DIM,format_args!("Kernel initialization"));
    }

    fn stage_bar(self, x: usize, y: usize, w: usize, h: usize, completed: usize) {
        self.rect(x,y,w,h,0x263e62);
        self.rect(x,y,w * completed.min(7) / 7,h,MINT);
    }

    pub fn finish_progress(self, report: &BootSummary) {
        let (x,y,s) = self.boot_origin();
        self.boot_header(report.status());
        self.boot_stages(report.completed);
        self.rect(x,y+176*s,146*s,7*s,0x0b1322);
        self.line(x+6*s,y+176*s,s,MINT,format_args!("Stages checked {}/7",report.completed.min(7)));
    }

    pub fn draw(self, hw: &Hardware, report: &BootSummary) {
        let (x,y,s) = self.boot_origin();
        self.rect(0,0,self.w,self.h,0x0b1322);
        self.boot_header(report.status());
        self.boot_stages(report.completed);
        let cell = |col:usize,row:usize,title:&str,value:fmt::Arguments| {
            let px=x+col*146*s;
            let py=y+(53+row*25)*s;
            let color=if col==0 { MINT } else { 0x94bbff };
            self.rect(px,py,142*s,22*s,0x17263b);
            self.rect(px,py,2*s,22*s,color);
            self.line(px+8*s,py+2*s,s,color,format_args!("{}",title));
            self.line(px+8*s,py+12*s,s,WHITE,value);
        };
        cell(0,0,"FIRST CPU",format_args!("{}",hw.cpu.value()));
        match (hw.cores,hw.threads) {
            (Some(c),Some(t)) => cell(1,0,"CORES / THREADS",format_args!("{} / {}",c,t)),
            _ => cell(1,0,"CORES / THREADS",format_args!("Not reported")),
        }
        match hw.kib {
            Some(k) if k%1024==0 => cell(0,1,"SYSTEM RAM",format_args!("{} MiB",k/1024)),
            Some(k) => cell(0,1,"SYSTEM RAM",format_args!("{} KiB",k)),
            None => cell(0,1,"SYSTEM RAM",format_args!("Not reported")),
        }
        match hw.speed {
            Some(v) => cell(1,1,"FIRST MODULE SPEED",format_args!("{} MT/s",v)),
            None => cell(1,1,"FIRST MODULE SPEED",format_args!("Not reported")),
        }
        cell(0,2,"BOARD MAKER",format_args!("{}",hw.maker.value()));
        cell(1,2,"BOARD MODEL",format_args!("{}",hw.board.value()));
        cell(0,3,"BIOS VERSION",format_args!("{}",hw.bios.value()));
        cell(1,3,"BIOS RELEASE",format_args!("{}",hw.date.value()));
        self.rect(x,y+153*s,288*s,17*s,0x17263b);
        self.line(x+4*s,y+154*s,s,DIM,format_args!("UEFI {}/3  Mappings {}/2  PIC {}",report.exit_attempt,report.mapped,
            if report.pic_masked { "masked" } else { "warning" }));
        self.line(x+4*s,y+162*s,s,if report.memory_ok { MINT } else { 0xffcf78 },
            format_args!("Memory {}  Free {} pages",if report.memory_ok { "verified" } else { "warning" },report.free_pages));
        self.line(x+6*s,y+176*s,s,MINT,format_args!("Stages checked {}/7",report.completed.min(7)));
        self.line(x+154*s,y+176*s,s,DIM,format_args!("Measuring init..."));
    }

    // Draw once after measuring the first complete diagnostic frame.
    pub fn draw_boot_time(self, ticks: Option<u64>, ns: Option<u64>) {
        let s = (self.w / 320).min(self.h / 200).min(4);
        let x = (self.w - 288 * s) / 2;
        let y = (self.h - 184 * s) / 2;
        self.rect(x+146*s,y+174*s,142*s,10*s,0x0b1322);
        let mut label = Label::default();
        struct Buf<'a> { bytes: &'a mut [u8; 64], n: usize }
        impl fmt::Write for Buf<'_> {
            fn write_str(&mut self, value: &str) -> fmt::Result {
                let end = self.n + value.len();
                if end > self.bytes.len() { return Err(fmt::Error); }
                self.bytes[self.n..end].copy_from_slice(value.as_bytes());
                self.n = end;
                Ok(())
            }
        }
        let mut bytes = [0;64];
        let mut buf = Buf { bytes: &mut bytes, n: 0 };
        match (ticks,ns) {
            (Some(_),Some(n)) => { let _ = write!(buf,"Init {}.{:03} ms", n/1_000_000,n/1000%1000); }
            (Some(t),None) => { let _ = write!(buf,"Init {}.{:03}M ticks",t/1_000_000,t/1000%1000); }
            _ => { let _ = write!(buf,"Timing unavailable"); }
        }
        label.set(core::str::from_utf8(&buf.bytes[..buf.n]).unwrap());
        self.line(x+154*s,y+176*s,s,DIM,format_args!("{}",label.value()));
    }
    pub fn fatal(self, title: &str, reason: fmt::Arguments, location: fmt::Arguments) {
        let s = (self.w / 320).min(self.h / 200).min(4);
        let x = (self.w - 272 * s) / 2;
        let y = (self.h - 150 * s) / 2;
        self.rect(0, 0, self.w, self.h, 0x170f1c);
        self.rect(x, y, 24 * s, 3 * s, 0xff727c);
        self.line(x, y + 12 * s, s, DIM, format_args!("Velix / 00072"));
        self.line(x, y + 30 * s, 2 * s, WHITE, format_args!("{}", title));
        self.text(x, y + 65 * s, s, 0xff727c, 2, reason);
        self.text(x, y + 84 * s, s, WHITE, 2, location);
        self.rect(x, y + 110 * s, 272 * s, s, 0x513143);
        self.line(
            x,
            y + 128 * s,
            s,
            DIM,
            format_args!("System halted. See COM1 for details."),
        );
    }
    pub fn error(self, msg: &str) {
        self.rect(0, 0, self.w, 48, 0x702036);
        self.line(12, 14, 2, WHITE, format_args!("{}", msg));
    }
}
struct Text {
    screen: Screen,
    start: usize,
    y: usize,
    scale: usize,
    color: u32,
    col: usize,
    cols: usize,
    rows: usize,
}
impl Text {
    fn newline(&mut self) {
        self.col = 0;
        self.rows = self.rows.saturating_sub(1);
        self.y = self.y.saturating_add(9 * self.scale);
    }
}
impl Write for Text {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for ch in text.chars() {
            if self.rows == 0 {
                return Err(fmt::Error);
            }
            match ch {
                '\n' => {
                    self.newline();
                    continue;
                }
                '\r' => {
                    self.col = 0;
                    continue;
                }
                '\t' => {
                    self.col = (self.col / 4 + 1) * 4;
                    continue;
                }
                _ => {}
            }
            if self.col >= self.cols {
                self.newline();
            }
            if self.rows == 0 {
                return Err(fmt::Error);
            }
            let s = self.scale;
            let x = self.start + self.col * 6 * s;
            for (j, row) in glyph(ch).iter().enumerate() {
                for k in 0..5 {
                    if row & (16 >> k) != 0 {
                        self.screen
                            .rect(x + k * s, self.y + j * s, s, s, self.color);
                    }
                }
            }
            self.col += 1;
        }
        Ok(())
    }
}
fn glyph(c: char) -> [u8; 7] {
    match c {
        'A'..='Z' => FONT[c as usize - 65],
        '0'..='9' => FONT[26 + c as usize - 48],
        '/' => FONT[36],
        ' ' => FONT[37],
        '.' => FONT[38],
        ':' => FONT[39],
        '-' => FONT[40],
        '_' => FONT[41],
        'a' => [0, 0, 14, 1, 15, 17, 15],
        'b' => [16, 16, 30, 17, 17, 17, 30],
        'c' => [0, 0, 15, 16, 16, 16, 15],
        'd' => [1, 1, 15, 17, 17, 17, 15],
        'e' => [0, 0, 14, 17, 31, 16, 14],
        'f' => [6, 9, 8, 28, 8, 8, 8],
        'g' => [0, 15, 17, 17, 15, 1, 14],
        'h' => [16, 16, 30, 17, 17, 17, 17],
        'i' => [4, 0, 12, 4, 4, 4, 14],
        'j' => [2, 0, 6, 2, 2, 18, 12],
        'k' => [16, 16, 18, 20, 24, 20, 18],
        'l' => [12, 4, 4, 4, 4, 4, 14],
        'm' => [0, 0, 26, 21, 21, 21, 21],
        'n' => [0, 0, 30, 17, 17, 17, 17],
        'o' => [0, 0, 14, 17, 17, 17, 14],
        'p' => [0, 30, 17, 17, 30, 16, 16],
        'q' => [0, 15, 17, 17, 15, 1, 1],
        'r' => [0, 0, 22, 25, 16, 16, 16],
        's' => [0, 0, 15, 16, 14, 1, 30],
        't' => [8, 8, 28, 8, 8, 9, 6],
        'u' => [0, 0, 17, 17, 17, 19, 13],
        'v' => [0, 0, 17, 17, 17, 10, 4],
        'w' => [0, 0, 17, 17, 21, 21, 10],
        'x' => [0, 0, 17, 10, 4, 10, 17],
        'y' => [0, 17, 17, 17, 15, 1, 14],
        'z' => [0, 0, 31, 2, 4, 8, 31],
        '!' => [4, 4, 4, 4, 4, 0, 4],
        '"' => [10, 10, 10, 0, 0, 0, 0],
        '#' => [10, 10, 31, 10, 31, 10, 10],
        '$' => [4, 15, 20, 14, 5, 30, 4],
        '%' => [24, 25, 2, 4, 8, 19, 3],
        '&' => [12, 18, 20, 8, 21, 18, 13],
        '\'' => [4, 4, 8, 0, 0, 0, 0],
        '(' => [2, 4, 8, 8, 8, 4, 2],
        ')' => [8, 4, 2, 2, 2, 4, 8],
        '*' => [0, 4, 21, 14, 21, 4, 0],
        '+' => [0, 4, 4, 31, 4, 4, 0],
        ',' => [0, 0, 0, 0, 6, 4, 8],
        ';' => [0, 4, 4, 0, 6, 4, 8],
        '<' => [2, 4, 8, 16, 8, 4, 2],
        '=' => [0, 0, 31, 0, 31, 0, 0],
        '>' => [8, 4, 2, 1, 2, 4, 8],
        '?' => [14, 17, 1, 2, 4, 0, 4],
        '@' => [14, 17, 23, 21, 23, 16, 14],
        '[' => [14, 8, 8, 8, 8, 8, 14],
        ']' => [14, 2, 2, 2, 2, 2, 14],
        '\\' => [16, 16, 8, 4, 2, 1, 1],
        '^' => [4, 10, 17, 0, 0, 0, 0],
        '`' => [8, 4, 2, 0, 0, 0, 0],
        '{' => [3, 4, 4, 8, 4, 4, 3],
        '}' => [24, 4, 4, 2, 4, 4, 24],
        '|' => [4; 7],
        '~' => [0, 0, 9, 22, 0, 0, 0],
        _ => [31, 17, 21, 17, 21, 17, 31],
    }
}
const FONT: [[u8; 7]; 42] = [
    [14, 17, 17, 31, 17, 17, 17],
    [30, 17, 17, 30, 17, 17, 30],
    [15, 16, 16, 16, 16, 16, 15],
    [30, 17, 17, 17, 17, 17, 30],
    [31, 16, 16, 30, 16, 16, 31],
    [31, 16, 16, 30, 16, 16, 16],
    [15, 16, 16, 23, 17, 17, 15],
    [17, 17, 17, 31, 17, 17, 17],
    [14, 4, 4, 4, 4, 4, 14],
    [7, 2, 2, 2, 2, 18, 12],
    [17, 18, 20, 24, 20, 18, 17],
    [16, 16, 16, 16, 16, 16, 31],
    [17, 27, 21, 21, 17, 17, 17],
    [17, 25, 25, 21, 19, 19, 17],
    [14, 17, 17, 17, 17, 17, 14],
    [30, 17, 17, 30, 16, 16, 16],
    [14, 17, 17, 17, 21, 18, 13],
    [30, 17, 17, 30, 20, 18, 17],
    [15, 16, 16, 14, 1, 1, 30],
    [31, 4, 4, 4, 4, 4, 4],
    [17, 17, 17, 17, 17, 17, 14],
    [17, 17, 17, 17, 17, 10, 4],
    [17, 17, 17, 21, 21, 21, 10],
    [17, 17, 10, 4, 10, 17, 17],
    [17, 17, 10, 4, 4, 4, 4],
    [31, 1, 2, 4, 8, 16, 31],
    [14, 17, 19, 21, 25, 17, 14],
    [4, 12, 4, 4, 4, 4, 14],
    [14, 17, 1, 2, 4, 8, 31],
    [30, 1, 1, 14, 1, 1, 30],
    [2, 6, 10, 18, 31, 2, 2],
    [31, 16, 16, 30, 1, 1, 30],
    [14, 16, 16, 30, 17, 17, 14],
    [31, 1, 2, 4, 8, 8, 8],
    [14, 17, 17, 14, 17, 17, 14],
    [14, 17, 17, 15, 1, 1, 14],
    [1, 1, 2, 4, 8, 16, 16],
    [0; 7],
    [0, 0, 0, 0, 0, 6, 6],
    [0, 4, 4, 0, 4, 4, 0],
    [0, 0, 0, 31, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 31],
];

#[cfg(test)]
mod tests {
    use super::*;
    fn mode(format: u32) -> Info {
        Info {
            version: 0,
            width: 320,
            height: 200,
            stride: 323,
            format,
            masks: [0xf800, 0x7e0, 31, 0],
        }
    }
    #[test]
    fn framebuffer_wire_roundtrip_and_rejection() {
        let mut v = vec![0_u32;323*200];
        let base = v.as_mut_ptr() as usize;
        assert_eq!(Screen::decode_wire(&[0;WIRE_BYTES],None), Ok(None));
        let mut mask32 = mode(2);
        mask32.masks = [0x3ff00000,0xffc00,1023,0xc0000000];
        for i in [mode(0),mode(1),mode(2),mask32] {
            let s = unsafe { Screen::from_mode(base,323*200*4,&i) }.unwrap();
            assert_eq!(s.aperture(),(base as u64,s.used_bytes() as u64,323*200*4));
            let wire = Screen::encode_wire(Some(s));
            assert_eq!(Screen::decode_wire(&wire,Some(s)),Ok(Some(s)));
            assert_eq!(Screen::decode_wire(&wire,None),Err(WireError::Range));
            assert_eq!(Screen::decode_wire(&[0;WIRE_BYTES],Some(s)),Err(WireError::Range));
            assert_eq!(Screen::decode_wire(&wire[..63],Some(s)),Err(WireError::Layout));
            let mut bad = wire;
            bad[24] ^= 1;
            assert_eq!(Screen::decode_wire(&bad,Some(s)),Err(WireError::Integrity));
            for offset in [8,16,24,28,32,36,40,52,60] {
                let mut bad = wire;
                bad[offset] ^= 1;
                let checksum = wire_checksum(&bad[..56]);
                bad[56..60].copy_from_slice(&checksum.to_le_bytes());
                assert!(Screen::decode_wire(&bad,Some(s)).is_err(), "offset {}", offset);
            }
        }
        let mut absent = [0;WIRE_BYTES];
        absent[63]=1;
        assert_eq!(Screen::decode_wire(&absent,None),Err(WireError::Protocol));
    }

    #[test]
    fn channel_order() {
        for (f, want) in [(0, 0x563412), (1, 0x123456)] {
            assert_eq!(Pixels::parse(&mode(f)).unwrap().encode(0x123456), want);
        }
    }
    #[test]
    fn ten_bit() {
        let mut i = mode(2);
        i.masks = [0x3ff00000, 0xffc00, 1023, 0xc0000000];
        let p = Pixels::parse(&i).unwrap();
        assert_eq!(p.encode(0xffffff), 0x3fffffff);
        assert_eq!(p.encode(0xff0000), 0x3ff00000);
    }
    #[test]
    fn rejects_bad_formats() {
        assert!(Pixels::parse(&mode(3)).is_none());
        for masks in [
            [0, 1, 2, 0],
            [1, 1, 2, 0],
            [5, 2, 8, 0xfff0],
            [255, 65280, 16711680, 0],
            [0xf800, 0x7e0, 31, 1],
        ] {
            let mut i = mode(2);
            i.masks = masks;
            assert!(Pixels::parse(&i).is_none());
        }
    }
    #[test]
    fn bounds() {
        let mut i = mode(1);
        for (base, size) in [
            (0, 300000),
            (1, 300000),
            (4, 258399),
            (usize::MAX - 3, 300000),
        ] {
            assert!(unsafe { Screen::from_mode(base, size, &i) }.is_none());
        }
        i.stride = 319;
        assert!(unsafe { Screen::from_mode(4, 300000, &i) }.is_none());
        i.stride = u32::MAX;
        i.height = u32::MAX;
        assert!(unsafe { Screen::from_mode(4, usize::MAX, &i) }.is_none());
    }
    #[test]
    fn rgb565_clipping() {
        let mut v = vec![0xabcd_u16; 323 * 200 + 1];
        let s =
            unsafe { Screen::from_mode(v.as_mut_ptr() as usize, 323 * 200 * 2, &mode(2)) }.unwrap();
        s.rect(319, 199, usize::MAX, usize::MAX, 0x00ff00);
        s.rect(usize::MAX, 1, 10, 10, 0xffffff);
        assert_eq!(v[199 * 323 + 319], 0x7e0);
        assert_eq!(v.iter().filter(|&&c| c != 0xabcd).count(), 1);
    }
    #[test]
    fn padded_surface() {
        let mut v = vec![0_u32; 323 * 200 + 1];
        let s =
            unsafe { Screen::from_mode(v.as_mut_ptr() as usize, 323 * 200 * 4, &mode(1)) }.unwrap();
        s.disc(0, 0, 3, 0xff0000);
        assert_eq!(v[0], 0xff0000);
        assert_eq!(v[3], 0xff0000);
        assert_eq!(v[4], 0);
        s.draw(&Hardware::default(), &BootSummary::default());
        assert!(v[..323 * 200]
            .chunks_exact(323)
            .all(|row| row[320..] == [0; 3]));
        assert_eq!(v[323 * 200], 0);
    }

    #[test]
    fn progress_bar_tracks_completed_stages() {
        let mut v = vec![0xdeadbeef_u32; 323 * 200 + 1];
        let s = unsafe { Screen::from_mode(v.as_mut_ptr() as usize, 323 * 200 * 4, &mode(1)) }.unwrap();
        for n in 0..=7 {
            s.draw_progress(n,"Stage");
            let strip = &v[180*323+16..180*323+304];
            let filled = 288*n/7;
            for i in 0..7 {
                let px=16+5+40*i;
                assert_eq!(v[54*323+px],if i < n { MINT } else { 0x263e62 });
            }
            assert!(strip[..filled].iter().all(|&p| p == MINT));
            assert!(strip[filled..].iter().all(|&p| p == 0x263e62));
        }
        assert!(v[..323*200].chunks_exact(323).all(|row| row[320..] == [0xdeadbeef;3]));
        assert_eq!(v[323*200],0xdeadbeef);
    }

    #[test]
    fn final_dashboard_status_pixels() {
        let mut v = vec![0_u32; 323 * 200];
        let s = unsafe { Screen::from_mode(v.as_mut_ptr() as usize, 323 * 200 * 4, &mode(1)) }.unwrap();
        let mut report = BootSummary { completed: 7,mapped: 2,pic_masked: true,display: true,
            memory_ok: true,exit_attempt: 2,free_pages: 1 };
        s.draw(&Hardware::default(),&report);
        assert_eq!(v[12*323+196],0x203f39);
        report.mapped=1;
        s.finish_progress(&report);
        assert_eq!(v[12*323+196],0x493717);
        assert_eq!(v[180*323+303],MINT);
    }

    #[test]
    fn printable_ascii() {
        for b in 33u8..=126 {
            let g = glyph(b as char);
            assert_ne!(g, glyph('☃'));
            assert_ne!(g, [0; 7]);
            assert!(g.iter().all(|v| *v < 32));
        }
        for b in b'a'..=b'z' {
            assert_ne!(glyph(b as char), glyph(b.to_ascii_uppercase() as char));
        }
    }
    #[test]
    fn wraps_and_limits() {
        let mut v = vec![0u32; 323 * 200];
        let s =
            unsafe { Screen::from_mode(v.as_mut_ptr() as usize, 323 * 200 * 4, &mode(1)) }.unwrap();
        s.text(309, 0, 1, WHITE, 2, format_args!("AAA\nA"));
        assert_eq!(v[310], WHITE);
        assert_eq!(v[316], WHITE);
        assert_eq!(v[9 * 323 + 310], WHITE);
        assert_eq!(v[18 * 323 + 310], 0);
    }
    #[test]
    fn scaled_multiline() {
        let mut v = vec![0u32; 323 * 200];
        let s =
            unsafe { Screen::from_mode(v.as_mut_ptr() as usize, 323 * 200 * 4, &mode(1)) }.unwrap();
        s.text(0, 0, 2, WHITE, 2, format_args!("A\r\n\tA"));
        assert_eq!(&v[2..8], &[WHITE; 6]);
        assert_eq!(v[323 + 2], WHITE);
        assert_eq!(v[18 * 323 + 50], WHITE);
    }
    #[test]
    fn fallback_and_edges() {
        let mut v = vec![0u32; 323 * 200];
        let s =
            unsafe { Screen::from_mode(v.as_mut_ptr() as usize, 323 * 200 * 4, &mode(1)) }.unwrap();
        s.line(0, 0, 0, WHITE, format_args!("A"));
        s.line(usize::MAX, 0, 1, WHITE, format_args!("A"));
        s.line(0, 194, 1, WHITE, format_args!("A"));
        assert!(v.iter().all(|c| *c == 0));
        s.line(0, 0, 1, WHITE, format_args!("☃A"));
        assert_eq!(v[7], WHITE);
    }
}
