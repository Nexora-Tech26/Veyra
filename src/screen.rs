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
    rgb: bool,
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
    let (w, h, stride) = (i.width as usize, i.height as usize, i.stride as usize);
    let len = stride.checked_mul(h)?.checked_mul(4)?;
    let base = mode.base as usize;
    if w < 320
        || h < 200
        || stride < w
        || len > mode.size
        || base == 0
        || base % 4 != 0
        || base.checked_add(len).is_none()
        || i.format > 1
    {
        return None;
    }
    Some(Screen {
        base,
        stride,
        w,
        h,
        rgb: i.format == 0,
    })
}

const MINT: u32 = 0x57e6bf;
const WHITE: u32 = 0xf0f6ff;
const DIM: u32 = 0xa7bad4;
impl Screen {
    fn rect(self, x: usize, y: usize, w: usize, h: usize, c: u32) {
        let color = if self.rgb { c.swap_bytes() >> 8 } else { c };
        for row in y..(y + h).min(self.h) {
            for col in x..(x + w).min(self.w) {
                // The GOP aperture and pitch were validated before the handoff.
                unsafe {
                    ptr::write_volatile((self.base as *mut u32).add(row * self.stride + col), color)
                }
            }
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
            format_args!("KERNEL / 00006"),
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
        self.rect(x, y + 140 * s, 272 * s, s, 0x334560);
    }
    pub fn fatal(self, title: &str, reason: fmt::Arguments, location: fmt::Arguments) {
        let s = (self.w / 320).min(self.h / 200).min(4);
        let x = (self.w - 272 * s) / 2;
        let y = (self.h - 150 * s) / 2;
        self.rect(0, 0, self.w, self.h, 0x170f1c);
        self.rect(x, y, 24 * s, 3 * s, 0xff727c);
        self.line(x, y + 12 * s, s, DIM, format_args!("VEYRA / 00006"));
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
