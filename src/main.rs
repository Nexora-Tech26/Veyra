#![no_std]
#![no_main]
use core::{arch::asm, panic::PanicInfo};

unsafe fn out(port: u16, value: u8) {
    asm!("out dx, al", in("dx") port, in("al") value);
}

fn serial(bytes: &[u8]) {
    unsafe {
        for byte in bytes {
            loop {
                let flags: u8;
                asm!("in al, dx", in("dx") 0x3fdu16, out("al") flags);
                if flags & 32 != 0 {
                    break;
                }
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
    serial(b"VEYRA_PANIC\r\n");
    stop()
}

type Map =
    unsafe extern "efiapi" fn(&mut usize, *mut u64, &mut usize, &mut usize, &mut u32) -> usize;
type Exit = unsafe extern "efiapi" fn(usize, usize) -> usize;
static mut BUFFER: [u64; 16384] = [0; 16384];

#[no_mangle]
pub unsafe extern "efiapi" fn efi_main(image: usize, table: *const usize) -> ! {
    // UEFI x64 SystemTable.BootServices and BootServices table offsets.
    let services = *table.add(96 / 8) as *const usize;
    let map: Map = core::mem::transmute(*services.add(56 / 8));
    let exit: Exit = core::mem::transmute(*services.add(232 / 8));
    for _ in 0..3 {
        let (mut size, mut key, mut stride, mut version) = (131072, 0, 0, 0);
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
        if exit(image, key) == 0 {
            asm!("cli");
            kernel();
        }
    }
    serial(b"VEYRA_BOOT_ERROR\r\n");
    stop()
}

fn kernel() -> ! {
    unsafe {
        for (reg, value) in [(1, 0), (3, 128), (0, 1), (1, 0), (3, 3), (2, 199), (4, 11)] {
            out(0x3f8 + reg, value);
        }
    }
    serial(b"\r\nVEYRA_KERNEL_BOOT_OK\r\n");
    stop()
}
