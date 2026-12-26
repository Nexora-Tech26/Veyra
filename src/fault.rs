//! AMD64 early fatal exceptions. No interrupt return or scheduler yet.
use crate::{log, serial, stop, Error, DISPLAY};
use core::{
    arch::{asm, global_asm},
    fmt,
    sync::atomic::{AtomicBool, Ordering},
};

static ACTIVE: AtomicBool = AtomicBool::new(false);
pub fn report(title: &str, reason: fmt::Arguments, location: fmt::Arguments) -> ! {
    unsafe { asm!("cli", options(nostack)) }
    if ACTIVE.swap(true, Ordering::Relaxed) {
        serial(b"VEYRA_NESTED_FAULT\r\n");
        stop()
    }
    log(
        Error,
        "fatal",
        format_args!("{} / {} / {}", title, reason, location),
    );
    if let Some(screen) = unsafe { DISPLAY } {
        screen.fatal(title, reason, location);
    }
    serial(if title == "KERNEL PANIC" {
        b"VEYRA_PANIC\r\n"
    } else {
        b"VEYRA_EXCEPTION\r\n"
    });
    stop()
}

// #UD and #BP have no pushed error code. Pass vector and saved RIP
// in the Win64 argument registers and reserve shadow space before call.
global_asm!(
    ".text",
    "veyra_ud:", "mov ecx, 6", "jmp 2f",
    "veyra_bp:", "mov ecx, 3",
    "2:", "cld", "mov rdx, [rsp]", "and rsp, -16", "sub rsp, 32",
    "call {handler}", "ud2",
    handler=sym exception
);
extern "C" {
    fn veyra_ud();
    fn veyra_bp();
}
extern "win64" fn exception(vector: u64, rip: u64) -> ! {
    let cause = if vector == 6 {
        "INVALID OPCODE"
    } else {
        "BREAKPOINT"
    };
    report(
        "CPU EXCEPTION",
        format_args!("VECTOR {} / {}", vector, cause),
        format_args!("SAVED RIP 0X{:016X}", rip),
    )
}

#[repr(C, packed)]
struct Idtr {
    limit: u16,
    base: u64,
}
#[repr(align(16))]
struct Table([u128; 256]);
static mut IDT: Table = Table([0; 256]);

// Called once on the bootstrap CPU with interrupts disabled after EFI exit.
pub unsafe fn install() {
    let cs: u16;
    asm!("mov {0:x}, cs",out(reg) cs,options(nostack,nomem));
    for (n, handler) in [(3, veyra_bp as usize), (6, veyra_ud as usize)] {
        let addr = handler as u128;
        IDT.0[n] =
            (addr & 0xffff) | ((cs as u128) << 16) | (0x8eu128 << 40) | ((addr & !0xffff) << 32);
    }
    let idtr = Idtr {
        limit: 4095,
        base: core::ptr::addr_of!(IDT) as u64,
    };
    asm!("lidt [{}]",in(reg)&idtr,options(nostack));
}
