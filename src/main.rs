#![no_std]
#![no_main]
mod boot;
mod screen;
static mut DISPLAY: Option<screen::Screen> = None;
use core::{arch::asm, panic::PanicInfo};

unsafe fn out(port: u16, value: u8) {
    asm!("out dx, al", in("dx") port, in("al") value);
}

fn serial(bytes: &[u8]) {
    unsafe {
        for byte in bytes {
            let mut ready = false;
            for _ in 0..65536 {
                let flags: u8;
                asm!("in al, dx", in("dx") 0x3fdu16, out("al") flags);
                if flags & 32 != 0 {
                    ready = true;
                    break;
                }
            }
            if !ready {
                return;
            }
            out(0x3f8, *byte);
        }
    }
}

fn stop() -> ! {
    loop {
        unsafe { asm!("cli", "hlt") }
    }
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    unsafe {
        if let Some(s) = DISPLAY {
            s.error("KERNEL PANIC")
        }
    }
    serial(b"VEYRA_PANIC\r\n");
    stop()
}

type Map =
    unsafe extern "efiapi" fn(&mut usize, *mut u64, &mut usize, &mut usize, &mut u32) -> usize;
type Exit = unsafe extern "efiapi" fn(usize, usize) -> usize;
static mut BUFFER: [u64; boot::CAPACITY / 8] = [0; boot::CAPACITY / 8];

#[no_mangle]
pub unsafe extern "efiapi" fn efi_main(image: usize, table: *const usize) -> ! {
    // UEFI x64 SystemTable.BootServices and BootServices table offsets.
    let services = *table.add(96 / 8) as *const usize;
    DISPLAY = screen::locate(services);
    let map: Map = core::mem::transmute(*services.add(56 / 8));
    let exit: Exit = core::mem::transmute(*services.add(232 / 8));
    for _ in 0..3 {
        let (mut size, mut key, mut stride, mut version) = (boot::CAPACITY, 0, 0, 0);
        if map(
            &mut size,
            core::ptr::addr_of_mut!(BUFFER).cast(),
            &mut key,
            &mut stride,
            &mut version,
        ) != 0
        {
            break;
        }
        if size > boot::CAPACITY {
            break;
        }
        if exit(image, key) == 0 {
            asm!("cli");
            // Firmware will never write BUFFER again after successful exit.
            let bytes = core::slice::from_raw_parts(core::ptr::addr_of!(BUFFER).cast::<u8>(), size);
            kernel(boot::BootInfo {
                version: boot::VERSION,
                map: bytes,
                stride,
                descriptor_version: version,
                framebuffer: DISPLAY,
            });
        }
    }
    if let Some(s) = DISPLAY {
        s.error("UEFI HANDOFF ERROR")
    }
    serial(b"VEYRA_BOOT_ERROR\r\n");
    stop()
}

unsafe fn kernel(info: boot::BootInfo<'static, screen::Screen>) -> ! {
    unsafe {
        for (reg, value) in [(1, 0), (3, 128), (0, 1), (1, 0), (3, 3), (2, 199), (4, 11)] {
            out(0x3f8 + reg, value);
        }
    }
    let Ok(memory) = info.validate() else {
        if let Some(s) = info.framebuffer {
            s.error("BOOT INFO INVALID")
        }
        serial(b"\r\nVEYRA_BOOT_ERROR INVALID_BOOT_INFO\r\n");
        stop()
    };
    serial(b"\r\nVEYRA_BOOTINFO_V1_OK\r\n");
    if let Some(s) = info.framebuffer {
        let id = core::arch::x86_64::__cpuid(0);
        let mut name = [0u8; 12];
        for (i, v) in [id.ebx, id.edx, id.ecx].iter().enumerate() {
            name[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        s.draw(
            core::str::from_utf8(&name).unwrap_or("UNKNOWN"),
            memory.free_pages / 256,
            memory.entries,
        );
        serial(b"\r\nVEYRA_FRAMEBUFFER_OK\r\n");
    } else {
        serial(b"\r\nVEYRA_NO_FRAMEBUFFER\r\n");
    }
    serial(b"\r\nVEYRA_KERNEL_BOOT_OK\r\n");
    stop()
}
