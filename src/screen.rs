use core::{
    fmt::{self, Write},
    ptr,
};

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

#[derive(Clone, Copy)]
pub struct Screen {
    base: usize,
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

#[derive(Clone, Copy)]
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
        {
            return None;
        }
        Some(Self {
            base,
            stride,
            w,
            h,
            pixels,
        })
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
        let _ = Text(self, x, y, s, c).write_fmt(args);
    }
    pub fn draw(self, cpu: &str, mib: u64, entries: usize, largest: u64) {
        let s = (self.w / 320).min(self.h / 200).min(4);
        let x = (self.w - 272 * s) / 2;
        let y = (self.h - 160 * s) / 2;
        self.rect(0, 0, self.w, self.h, 0x0b1322);
        self.rect(x, y, 24 * s, 3 * s, MINT);
        self.line(x, y + 13 * s, 3 * s, WHITE, format_args!("VEYRA"));
        self.line(
            x + 107 * s,
            y + 26 * s,
            s,
            DIM,
            format_args!("KERNEL / 00007"),
        );
        for (row, msg) in [
            "AMD64  /  UEFI 64",
            "BOOT INFO V1 VALID",
            "FRAMEBUFFER READY",
            "BOOT TEST COMPLETE",
        ]
        .iter()
        .enumerate()
        {
            let dy = y + [49, 104, 121, 153][row] * s;
            self.rect(x, dy + s, 5 * s, 5 * s, if row == 0 { DIM } else { MINT });
            self.line(x + 12 * s, dy, s, WHITE, format_args!("{}", msg));
        }
        self.line(
            x,
            y + 66 * s,
            s,
            DIM,
            format_args!("CPU {}  /  {} MIB FREE", cpu, mib),
        );
        self.line(
            x,
            y + 83 * s,
            s,
            DIM,
            format_args!(
                "DISPLAY {} X {}  /  MAP {} ENTRIES",
                self.w, self.h, entries
            ),
        );
        self.line(
            x + 135 * s,
            y + 104 * s,
            s,
            MINT,
            format_args!("LARGEST {} MIB", largest),
        );
        self.line(
            x + 135 * s,
            y + 121 * s,
            s,
            DIM,
            format_args!("{} / PITCH {}", self.pixels.label, self.stride),
        );
        for (i, color) in [0xff626a, 0x57e6bf, 0x629fff].into_iter().enumerate() {
            self.disc(x + (238 + 14 * i) * s, y + 24 * s, (4 * s) as u16, color);
        }
        self.rect(x, y + 140 * s, 272 * s, s, 0x334560);
    }
    pub fn fatal(self, title: &str, reason: fmt::Arguments, location: fmt::Arguments) {
        let s = (self.w / 320).min(self.h / 200).min(4);
        let x = (self.w - 272 * s) / 2;
        let y = (self.h - 150 * s) / 2;
        self.rect(0, 0, self.w, self.h, 0x170f1c);
        self.rect(x, y, 24 * s, 3 * s, 0xff727c);
        self.line(x, y + 12 * s, s, DIM, format_args!("VEYRA / 00007"));
        self.line(x, y + 30 * s, 2 * s, WHITE, format_args!("{}", title));
        self.line(x, y + 65 * s, s, 0xff727c, reason);
        self.line(x, y + 84 * s, s, WHITE, location);
        self.rect(x, y + 110 * s, 272 * s, s, 0x513143);
        self.line(
            x,
            y + 128 * s,
            s,
            DIM,
            format_args!("SYSTEM HALTED / SEE COM1 FOR DETAILS"),
        );
    }
    pub fn error(self, msg: &str) {
        self.rect(0, 0, self.w, 48, 0x702036);
        self.line(12, 14, 2, WHITE, format_args!("{}", msg));
    }
}
struct Text(Screen, usize, usize, usize, u32);
impl Write for Text {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for b in text.bytes() {
            let idx = match b.to_ascii_uppercase() {
                b'A'..=b'Z' => (b.to_ascii_uppercase() - 65) as usize,
                b'0'..=b'9' => 26 + (b - 48) as usize,
                b'/' => 36,
                b'.' => 38,
                b':' => 39,
                b'-' => 40,
                b'_' => 41,
                _ => 37,
            };
            for (j, row) in FONT[idx].iter().enumerate() {
                for k in 0..5 {
                    if row & (16 >> k) != 0 {
                        self.0.rect(
                            self.1 + k * self.3,
                            self.2 + j * self.3,
                            self.3,
                            self.3,
                            self.4,
                        )
                    }
                }
            }
            self.1 += 6 * self.3;
        }
        Ok(())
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
        s.draw("TEST", 208, 114, 163);
        assert!(v[..323 * 200]
            .chunks_exact(323)
            .all(|row| row[320..] == [0; 3]));
        assert_eq!(v[323 * 200], 0);
    }
}
