#![no_std]
#![no_main]
mod boot;
mod acpi;
mod init;
use init::Stage;
mod heap;

#[repr(align(4096))]
struct HeapStorage([u8; 65536]);
static mut EARLY_HEAP: HeapStorage = HeapStorage([0; 65536]);
mod paging;
mod fault;
mod logger;
use logger::{log, Level::*};
mod screen;
static mut DISPLAY: Option<screen::Screen> = None;
use core::{arch::asm, panic::PanicInfo};

unsafe fn out(port: u16, value: u8) {
    asm!("out dx, al", in("dx") port, in("al") value);
}

fn serial(bytes: &[u8]) -> bool {
    unsafe {
        for byte in bytes {
            let mut ready = false;
            for _ in 0..65536 {
                let flags: u8;
                asm!("in al, dx", in("dx") 0x3fdu16, out("al") flags);
                if flags == 0xff {
                    return false;
                }
                if flags & 32 != 0 {
                    ready = true;
                    break;
                }
            }
            if !ready {
                return false;
            }
            out(0x3f8, *byte);
        }
    }
    true
}

fn stop() -> ! {
    loop {
        unsafe { asm!("cli", "hlt") }
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    if let Some(loc) = info.location() {
        fault::report(
            "KERNEL PANIC",
            format_args!("{}", info.message()),
            format_args!("{}:{}:{}", loc.file(), loc.line(), loc.column()),
        )
    }
    fault::report(
        "KERNEL PANIC",
        format_args!("{}", info.message()),
        format_args!("LOCATION UNKNOWN"),
    )
}

type Map =
    unsafe extern "efiapi" fn(&mut usize, *mut u64, &mut usize, &mut usize, &mut u32) -> usize;
type Exit = unsafe extern "efiapi" fn(usize, usize) -> usize;
static mut BUFFER: [u64; boot::CAPACITY / 8] = [0; boot::CAPACITY / 8];

// Firmware supplies readable EFI_TABLE_HEADERs. Validate before accessing fields.
unsafe fn check_header(ptr: *const usize, services: bool) -> u32 {
    if !ptr.is_null() && ptr.is_aligned() {
        let fields = *ptr.add(1);
        if boot::header_ok(*ptr as u64, fields as u32, (fields >> 32) as u32, services) {
            return fields as u32;
        }
    }
    serial(b"VEYRA_BOOT_ERROR EFI_HEADER\r\n");
    stop()
}

#[no_mangle]
pub unsafe extern "efiapi" fn efi_main(image: usize, table: *const usize) -> ! {
    unsafe {
        for (reg, value) in [(1, 0), (3, 128), (0, 1), (1, 0), (3, 3), (2, 199), (4, 11)] {
            out(0x3f8 + reg, value);
        }
    }
    serial(b"\r\n");
    log(Trace, "uefi", format_args!("Entered EFI stub"));
    // UEFI x64 SystemTable.BootServices and BootServices table offsets.
    let revision = check_header(table, false);
    let count = *table.add(104 / 8);
    let base = *table.add(112 / 8);
    if !boot::config_ok(base, count) {
        serial(b"VEYRA_BOOT_ERROR CONFIG_TABLES\r\n");
        stop()
    }
    let vendor = *table.add(24 / 8) as *const u16;
    let fw_revision = *table.add(32 / 8).cast::<u32>();
    // UEFI supplies a NUL-terminated CHAR16 string. Keep no firmware pointer.
    let mut firmware = boot::Firmware::capture(fw_revision, count, |i| {
        if vendor.is_null() || !vendor.is_aligned() { 0 } else { *vendor.add(i) }
    });
    // Only read the firmware-owned directory, never the advertised targets.
    for i in 0..count.min(4096) {
        let entry = (base + i * 24) as *const u8;
        firmware.system.record(entry.cast::<[u8; 16]>().read(), entry.add(16).cast::<u64>().read());
    }
    let services = *table.add(96 / 8) as *const usize;
    check_header(services, true);
    if image == 0 || [56, 232, 320].iter().any(|offset| *services.add(*offset / 8) == 0) {
        serial(b"VEYRA_BOOT_ERROR EFI_SERVICES\r\n");
        stop()
    }
    DISPLAY = screen::locate(services);
    let map: Map = core::mem::transmute(*services.add(56 / 8));
    let exit: Exit = core::mem::transmute(*services.add(232 / 8));
    for attempt in 1..=boot::EXIT_LIMIT {
        let (mut size, mut key, mut stride, mut version) = (boot::CAPACITY, 0, 0, 0);
        let status = map(
            &mut size,
            core::ptr::addr_of_mut!(BUFFER).cast(),
            &mut key,
            &mut stride,
            &mut version,
        );
        if status != 0 {
            log(
                Error,
                "uefi",
                format_args!(
                    "GetMemoryMap status={:#x} requested={} capacity={}",
                    status,
                    size,
                    boot::CAPACITY
                ),
            );
            break;
        }
        if let Err(e) = boot::map_layout(size,stride,version) {
            log(Error,"uefi",format_args!("Memory map preflight failed: {:?} size={} stride={} version={}",e,size,stride,version));
            break;
        }
        // Capture the integrity receipt before ExitBootServices. No EFI call
        // or allocation occurs between GetMemoryMap and the exit attempt.
        let checksum = {
            let bytes = core::slice::from_raw_parts(core::ptr::addr_of!(BUFFER).cast::<u8>(),size);
            boot::map_checksum(bytes)
        };
        // Isolated CI image: exercise the real firmware's stale-key rejection.
        if cfg!(feature = "test-retry") && attempt == 1 { key ^= 1; }
        let result = exit(image, key);
        if result == 0 {
            asm!("cli");
            log(Info,"handoff",format_args!("map_preflight=ok entries={} attempt={} checksum={:#010x}",size/stride,attempt,checksum));
            // The retained map storage stays in the image. Encode its real
            // identity address/capacity, but never trust it as a raw pointer.
            let addr = core::ptr::addr_of!(BUFFER) as u64;
            let mut wire = match boot::encode_handoff(size,stride,version,checksum,revision,attempt,addr,boot::CAPACITY,&firmware) {
                Ok(wire) => wire,
                Err(e) => {
                    log(Error,"handoff",format_args!("Cannot encode ABI: {:?}",e));
                    serial(b"VEYRA_BOOT_ERROR HANDOFF_ENCODE\r\n");
                    stop()
                }
            };
            wire[boot::FRAMEBUFFER_OFFSET..].copy_from_slice(&screen::Screen::encode_wire(DISPLAY));
            // Negative CI image only: corrupt ABI version after successful exit.
            if cfg!(feature = "test-handoff") { wire[8] ^= 1; }
            // Separate negative image: aligned but incorrect backing address.
            if cfg!(feature = "test-address") { wire[48..56].copy_from_slice(&(addr+8).to_le_bytes()); }
            // Corrupt a firmware revision byte in the isolated CI image.
            if cfg!(feature = "test-firmware") { wire[boot::FIRMWARE_OFFSET] ^= 1; }
            // Corrupt width without updating the checksum in the isolated CI image.
            if cfg!(feature = "test-framebuffer") { wire[boot::FRAMEBUFFER_OFFSET+24] ^= 1; }
            kernel(wire);
        }
        log(
            Warn,
            "uefi",
            format_args!("ExitBootServices attempt={} status={:#x}", attempt, result),
        );
        if !boot::retry_exit(result,attempt) {
            break;
        }
    }
    if let Some(s) = DISPLAY {
        s.error("UEFI HANDOFF ERROR")
    }
    log(Error, "uefi", format_args!("Memory map or handoff failed"));
    serial(b"VEYRA_BOOT_ERROR\r\n");
    stop()
}

unsafe fn kernel(wire: [u8;boot::HANDOFF_SIZE]) -> ! {
    // Start measuring immediately on entry to the kernel, following ExitBootServices.
    let has_tsc = core::arch::x86_64::__cpuid(1).edx & (1 << 4) != 0;
    let sample = || has_tsc.then(ticks);
    let mut progress = init::Progress::new(sample());
    fault::install();
    // The full static buffer was zero-initialized before UEFI wrote a prefix
    // and is no longer writable by firmware after successful exit. Trust only
    // this local storage, not an address supplied by the handoff header.
    let backing = core::slice::from_raw_parts(core::ptr::addr_of!(BUFFER).cast::<u8>(),boot::CAPACITY);
    // Retain the same-image GOP capture as the trust anchor for the wire range.
    let framebuffer = match screen::Screen::decode_wire(&wire[boot::FRAMEBUFFER_OFFSET..],DISPLAY) {
        Ok(s) => s,
        Err(e) => {
            log(Error,"handoff",format_args!("Rejected framebuffer: {:?}",e));
            if let Some(s) = DISPLAY { s.error("HANDOFF ABI ERROR"); }
            serial(b"VEYRA_BOOT_ERROR HANDOFF_ABI\r\n");
            stop()
        }
    };
    DISPLAY = framebuffer;
    let info = match boot::BootInfo::from_wire(&wire,backing,framebuffer) {
        Ok(info) => info,
        Err(e) => {
            log(Error,"handoff",format_args!("Rejected ABI: {:?}",e));
            if let Some(s) = framebuffer { s.error("HANDOFF ABI ERROR"); }
            serial(b"VEYRA_BOOT_ERROR HANDOFF_ABI\r\n");
            stop()
        }
    };
    log(Info,"handoff",format_args!("abi={} header_bytes={} map_bytes={} stride={} descriptor_version={} checksum={:#010x} exit_attempt={} map_addr={:#x} capacity={} owner=image-static verified",
        boot::HANDOFF_ABI,boot::HANDOFF_SIZE,info.map.len(),info.stride,info.descriptor_version,info.checksum,info.exit_attempt,info.map.as_ptr() as u64,backing.len()));
    let fw=&info.firmware;
    log(Info,"handoff",format_args!("firmware_wire=ok bytes={} vendor_bytes={} revision={:#010x} tables={} acpi_guid={} rsdp={:#x} smbios_guid={} entry={:#x}",
        boot::FIRMWARE_BYTES,fw.vendor_len(),fw.revision,fw.tables,fw.system.acpi.0,fw.system.acpi.1,fw.system.smbios.0,fw.system.smbios.1));
    if let Some(s) = info.framebuffer {
        let (w,h,pitch,len)=s.geometry();
        let (format,_)=s.format();
        log(Info,"handoff",format_args!("framebuffer_wire=ok bytes={} width={} height={} pitch={} format={} used_bytes={}",screen::WIRE_BYTES,w,h,pitch,format,len));
        s.draw_progress(0,"Starting kernel");
    } else {
        log(Info,"handoff",format_args!("framebuffer_wire=ok absent"));
    }
    log(Info,"progress",format_args!("completed=0/7 stage=Start"));
    let advance = |progress: &mut init::Progress, stage: Stage, label: &str| {
        progress.advance(stage, sample()).unwrap();
        let n = progress.completed();
        if let Some(s) = info.framebuffer {
            if !progress.complete() { s.draw_progress(n,label); }
        }
        log(Info,"progress",format_args!("completed={}/7 stage={:?}",n,stage));
    };
    advance(&mut progress,Stage::Faults,"Fault handlers ready");
    let (rsp, rbp): (u64,u64);
    let tr: u16;
    asm!("mov {}, rsp", out(reg) rsp, options(nomem, nostack, preserves_flags));
    asm!("mov {}, rbp", out(reg) rbp, options(nomem, nostack, preserves_flags));
    asm!("str {0:x}", out(reg) tr, options(nomem, nostack, preserves_flags));
    log(Info,"stack",format_args!("RSP={:#x} RBP={:#x} TR={:#x}",rsp,rbp,tr));
    fault::stack_info();

    let features = core::arch::x86_64::__cpuid(1);
    let apic = features.edx & (1<<9) != 0;
    let x2apic = features.ecx & (1<<21) != 0;
    log(Info,"irq",format_args!("APIC={} X2APIC={}",apic,x2apic));
    if apic && features.edx & (1<<5) != 0 {
        let (lo,hi):(u32,u32);
        asm!("rdmsr",in("ecx") 0x1bu32,out("eax") lo,out("edx") hi,options(nomem,nostack,preserves_flags));
        let base = ((hi as u64)<<32)|lo as u64;
        log(Info,"irq",format_args!("LAPIC base={:#x} enabled={} x2mode={} bsp={}",base & 0x000f_ffff_ffff_f000,base & (1<<11)!=0,base & (1<<10)!=0,base & (1<<8)!=0));
    }
    out(0x21,0xff);
    out(0xa1,0xff);
    let (master,slave):(u8,u8);
    asm!("in al, dx",in("dx") 0x21u16,out("al") master);
    asm!("in al, dx",in("dx") 0xa1u16,out("al") slave);
    log(Info,"irq",format_args!("PIC masks master={:#04x} slave={:#04x}",master,slave));
    let mut gdtr = [0u8; 10];
    let mut idtr = [0u8; 10];
    asm!("sgdt [{}]", in(reg) gdtr.as_mut_ptr(), options(nostack, preserves_flags));
    asm!("sidt [{}]", in(reg) idtr.as_mut_ptr(), options(nostack, preserves_flags));
    let gdt_limit = u16::from_le_bytes([gdtr[0], gdtr[1]]);
    let idt_limit = u16::from_le_bytes([idtr[0], idtr[1]]);
    let gdt_base = u64::from_le_bytes(gdtr[2..].try_into().unwrap());
    let idt_base = u64::from_le_bytes(idtr[2..].try_into().unwrap());
    let (cs, ss, ds, es, fs, gs): (u16,u16,u16,u16,u16,u16);
    asm!("mov {0:x}, cs", out(reg) cs, options(nomem, nostack, preserves_flags));
    asm!("mov {0:x}, ss", out(reg) ss, options(nomem, nostack, preserves_flags));
    asm!("mov {0:x}, ds", out(reg) ds, options(nomem, nostack, preserves_flags));
    asm!("mov {0:x}, es", out(reg) es, options(nomem, nostack, preserves_flags));
    asm!("mov {0:x}, fs", out(reg) fs, options(nomem, nostack, preserves_flags));
    asm!("mov {0:x}, gs", out(reg) gs, options(nomem, nostack, preserves_flags));
    log(Info, "descriptor", format_args!("GDT base={:#x} limit={} IDT base={:#x} limit={} entries={}", gdt_base,gdt_limit,idt_base,idt_limit,(idt_limit as usize+1)/16));
    log(Info, "descriptor", format_args!("CS={:#x} SS={:#x} DS={:#x} ES={:#x} FS={:#x} GS={:#x} CPL={}",cs,ss,ds,es,fs,gs,cs&3));
    let (cr0, cr3, cr4): (u64, u64, u64);
    asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
    asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
    asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
    let (lo, hi): (u32, u32);
    asm!("rdmsr", in("ecx") 0xc0000080u32, out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags));
    let efer = ((hi as u64) << 32) | lo as u64;
    log(Info, "cpu", format_args!("CR0={:#x} CR3={:#x} CR4={:#x} EFER={:#x}", cr0, cr3, cr4, efer));
    log(Info, "cpu", format_args!("PE={} PG={} PAE={} LMA={} NXE={} LA57={}", cr0 & 1 != 0, cr0 & (1<<31) != 0, cr4 & (1<<5) != 0, efer & (1<<10) != 0, efer & (1<<11) != 0, cr4 & (1<<12) != 0));
    log(Info, "kernel", format_args!("Entered AMD64 kernel"));
    log(Info, "idt", format_args!("Installed 256 fatal vector handlers"));
    if cfg!(feature = "test-panic") {
        panic!("CONTROLLED PANIC TEST")
    }
    if cfg!(feature = "test-bp") {
        asm!("int3", options(noreturn));
    }
    if cfg!(feature = "test-ud") {
        asm!("ud2", options(noreturn));
    }
    log(
        Debug,
        "boot",
        format_args!(
            "BootInfo v{} map_bytes={} stride={}",
            info.version,
            info.map.len(),
            info.stride
        ),
    );
    // Inspect clocks after the interrupt controllers and CPU registers.
    clock_info();
    monotonic_init();
    advance(&mut progress,Stage::Platform,"CPU and clocks ready");
    let memory = match info.validate() {
        Ok(m) => m,
        Err(e) => {
            log(Error, "boot", format_args!("Invalid BootInfo: {:?}", e));
            if let Some(s) = info.framebuffer {
                s.error("BOOT INFO INVALID")
            }
            serial(b"\r\nVEYRA_BOOT_ERROR INVALID_BOOT_INFO\r\n");
            stop()
        }
    };
    log(Info, "boot", format_args!("UEFI revision={:#x} exit_attempt={} map_checksum={:#010x} verified",
        info.uefi_revision, info.exit_attempt, info.checksum));
    let fw = &info.firmware;
    log(Info, "firmware", format_args!("vendor=[{}] revision={:#010x} tables={} truncated={}",
        fw.label(), fw.revision, fw.tables, fw.truncated));
    let t = &fw.system;
    log(Info, "tables", format_args!("scanned={} acpi_guid={} rsdp={:#x} smbios_guid={} entry={:#x}",
        fw.tables.min(4096), t.acpi.0, t.acpi.1, t.smbios.0, t.smbios.1));
    if fw.tables > 4096 { log(Warn, "tables", format_args!("Directory scan capped at 4096")); }
    let mut hw = screen::Hardware::default();
    match acpi::bios(t.smbios, info.map, info.stride) {
        Ok(b) => {
            use acpi::Bios;
            hw.bios.set(Bios::label(&b.version));
            hw.date.set(Bios::label(&b.date));
            log(Info,"bios",format_args!("vendor=[{}] version=[{}] date=[{}]",
                Bios::label(&b.vendor), Bios::label(&b.version), Bios::label(&b.date)));
            log(Info,"bios",format_args!("pci={:?} acpi={:?} uefi={:?}",b.pci,b.acpi,b.uefi));
        }
        Err(e) => log(Warn,"bios",format_args!("Skipped: {}",e)),
    }
    let mut maker = [0;64];
    use acpi::Identity;
    match acpi::smbios(Identity::System, t.smbios, info.map, info.stride, &mut maker) {
        Ok((major,minor,name)) => log(Info,"smbios",format_args!("version={}.{} manufacturer=[{}]", major,minor,name)),
        Err(e) => log(Warn,"smbios",format_args!("Skipped: {}",e)),
    }
    for (label, field) in [("manufacturer", Identity::BoardMaker),
                           ("model", Identity::BoardModel),
                           ("version", Identity::BoardVersion)] {
        match acpi::smbios(field, t.smbios, info.map, info.stride, &mut maker) {
            Ok((_,_,name)) => {
                match label {
                    "manufacturer" => hw.maker.set(name),
                    "model" => hw.board.set(name),
                    _ => {}
                }
                log(Info,"board",format_args!("{}=[{}]",label,name));
            },
            Err(reason) => log(Warn,"board",format_args!("{} unavailable ({})",label,reason)),
        }
    }
    match acpi::processors(t.smbios, info.map, info.stride, |i,m,v,c| {
        if i == 0 {
            hw.cpu.set(if v.is_empty() { m } else { v });
            hw.cores = c.cores;
            hw.threads = c.threads;
        }
        log(Info,"processor",format_args!("index={} maker=[{}] model=[{}] cores={:?} threads={:?} MHz={:?} max_MHz={:?}",
            i,m,v,c.cores,c.threads,c.current,c.maximum));
    }) {
        Ok(n) => log(Info,"smbios",format_args!("populated_sockets={}",n)),
        Err(e) => log(Warn,"smbios",format_args!("CPU scan stopped: {}",e)),
    }
    let mut topology = acpi::Topology::default();
    match acpi::arrays(t.smbios, info.map, info.stride, |index,a| {
        topology.add(&a);
        log(Info,"array",format_args!("index={} handle={:#x} usage={} max_bytes={} slots={} correction={}",
            index,a.handle,a.usage,a.bytes,a.slots,a.correction));
    }) {
        Ok(n) => log(Info,"ram",format_args!("arrays={}",n)),
        Err(e) => { topology.invalid = true; log(Warn,"ram",format_args!("Array scan stopped: {}",e)); },
    }
    let result = acpi::ram(t.smbios, info.map, info.stride, |index,d| {
        if index == 0 { hw.speed = d.speed; }
        topology.link(d.array,d.kib);
        log(Info,"ram",format_args!("slot={} KiB={:?} type={} MTs={:?} array={:#x}", index,d.kib,d.kind,d.speed,d.array));
    });
    if result.is_err() { topology.invalid = true; }
    match result {
        Ok(n) => log(Info,"ram",format_args!("devices={}",n)),
        Err(e) => log(Warn,"ram",format_args!("Skipped: {}",e)),
    }
    for g in topology.groups() {
        log(Info,"topology",format_args!("array={:#x} slots={} occupied={} empty={} unknown_sizes={} known_KiB={} status={}",
            g.handle,g.slots,g.used,g.empty,g.unknown,g.kib,g.status()));
    }
    hw.kib = topology.total();
    match topology.total() {
        Some(total) => log(Info,"topology",format_args!("system_KiB={}",total)),
        None => log(Warn,"topology",format_args!("Total unavailable: inconsistent or incomplete records")),
    }
    match acpi::inspect(t.acpi.1, info.map, info.stride) {
        Ok(root) => { log(Info, "acpi", format_args!(
            "RSDP revision={} checksums=ok rsdt={:#x} xsdt={:#x}",
            root.revision, root.rsdt, root.xsdt));
            let mut found = false;
            let mut power_found = false;
            let mut timer_found = false;
            for (name, addr, width) in [("XSDT", root.xsdt, 8), ("RSDT", root.rsdt as u64, 4)] {
                if addr == 0 { continue; }
                match acpi::scan(addr, width, info.map, info.stride) {
                    Ok(tables) => { log(Info, "acpi", format_args!(
                        "{} entries={} rejected={} MADT={:#x} FADT={:#x} HPET={:#x}",
                        name, tables.count, tables.rejected, tables.madt, tables.fadt, tables.hpet));
                        if !timer_found && tables.hpet != 0 {
                            match acpi::hpet(tables.hpet, info.map, info.stride) {
                                Ok(h) => {
                                    timer_found = true;
                                    log(Info, "hpet", format_args!(
                                        "base={:#x} timers={} bits={} number={} vendor={:#x} legacy={} min_tick={}",
                                        h.base, h.timers, h.bits, h.number, h.vendor, h.legacy, h.min_tick));
                                }
                                Err(e) => log(Warn, "hpet", format_args!("Skipped: {}", e)),
                            }
                        }
                        if !power_found && tables.fadt != 0 {
                            match acpi::fadt(tables.fadt, info.map, info.stride) {
                                Ok(p) => {
                                    power_found = true;
                                    let reduced = p.flags & (1 << 20) != 0;
                                    log(Info,"fadt",format_args!("flags={:#x} sci={} reduced={} reset={}",
                                        p.flags, p.sci, reduced, p.reset.is_some()));
                                    let labels = if reduced { ["sleep_ctrl","sleep_status"] } else { ["pm1a","pm1b"] };
                                    for (label, reg) in labels.into_iter().zip(p.controls) {
                                        if reg.address != 0 {
                                            log(Info,"fadt",format_args!("{} space={} address={:#x} bits={}",
                                                label, reg.space, reg.address, reg.bits));
                                        }
                                    }
                                    if let Some((r, value)) = p.reset {
                                        log(Info,"fadt",format_args!("reset space={} address={:#x} value={:#x}",
                                            r.space, r.address, value));
                                    }
                                }
                                Err(e) => log(Warn,"fadt",format_args!("Skipped: {}", e)),
                            }
                        }
                        if !found && tables.madt != 0 {
                            use acpi::Controller;
                            let result = acpi::madt(tables.madt, info.map, info.stride, |item| match item {
                                Controller::Cpu(id) => log(Info,"madt",format_args!("cpu apic_id={}", id)),
                                Controller::Io(id, base, gsi) => log(Info,"madt",format_args!(
                                    "ioapic id={} address={:#x} gsi={}", id, base, gsi)),
                            });
                            match result {
                                Ok((cpus, ios)) => {
                                    found = true;
                                    log(Info,"madt",format_args!("enabled={} ioapics={}", cpus, ios));
                                }
                                Err(e) => log(Warn,"madt",format_args!("Skipped: {}", e)),
                            }
                        }
                    },
                    Err(reason) => log(Warn, "acpi", format_args!("{} skipped: {}", name, reason)),
                }
            }
        },
        Err(reason) => log(Warn, "acpi", format_args!("RSDP skipped: {}", reason)),
    }
    advance(&mut progress,Stage::Map,"Memory map validated");
    let mut mapped = 0u8;
    // The inherited UEFI identity map must still be active. Restrict reads
    // to RAM descriptors in the validated map, excluding MMIO and holes.
    let read_entry = |addr: u64| {
        if addr < 4096 || addr >= (1 << 47) { return None; }
        let ram = info.map.chunks_exact(info.stride).any(|d| {
            let kind = u32::from_le_bytes(d[..4].try_into().unwrap());
            let start = u64::from_le_bytes(d[8..16].try_into().unwrap());
            let count = u64::from_le_bytes(d[24..32].try_into().unwrap());
            (1..=7).contains(&kind) && start <= addr && addr < start + count * 4096
        });
        ram.then(|| core::ptr::read_volatile(addr as *const u64))
    };
    let five = cr4 & (1 << 12) != 0;
    let sp: u64;
    asm!("mov {}, rsp", out(reg) sp, options(nomem, nostack, preserves_flags));
    for (name, va) in [("code", kernel as *const () as u64), ("stack", sp)] {
        match paging::translate(cr3, five, va, read_entry) {
            Some((pa, size)) => { mapped += 1; log(Info, "paging", format_args!(
                "{} va={:#x} pa={:#x} size={} levels={}", name, va, pa, size, if five {5} else {4})); },
            None => log(Warn, "paging", format_args!("{} unavailable", name)),
        }
    }
    let regions = memory.plan.regions();
    let pages: u64 = regions.iter().map(|r| (r.end - r.start) / 4096).sum();
    log(Info, "pmm", format_args!("regions={} pages={} first={:#x}",
        regions.len(), pages, regions.first().map_or(0, |r| r.start)));
    let mut frames = memory.plan.into_frames();
    let Some((a, b)) = frames.boot_pair() else {
        log(Error, "pmm", format_args!("Need 2 free pages, available={}", pages));
        serial(b"\r\nVEYRA_BOOT_ERROR LOW_MEMORY\r\n");
        if let Some(s) = info.framebuffer { s.error("LOW MEMORY"); }
        stop()
    };
    assert!(a < b && a % 4096 == 0 && b % 4096 == 0);
    log(Info, "pmm", format_args!("allocated=2 a={:#x} b={:#x} remaining={}", a, b, frames.remaining));
    frames.free_page(a).unwrap();
    assert_eq!(frames.free_page(a), Err(boot::FreeError::DoubleFree));
    assert_eq!(frames.remaining, pages - 1);
    let reused = frames.alloc_page().unwrap();
    assert_eq!(reused, a);
    log(Info, "pmm", format_args!("reused={:#x} double_free=rejected remaining={}", reused, frames.remaining));
    advance(&mut progress,Stage::Frames,"Physical frames ready");
    // Single boot CPU, interrupts masked. This image-owned storage is
    // borrowed once and remains separate from the physical frame pool.
    let mut heap = heap::Heap::new(&mut *core::ptr::addr_of_mut!(EARLY_HEAP.0));
    let tag = heap.allocate(5, 1).unwrap();
    tag.copy_from_slice(b"Velix");
    let block = heap.allocate(4096, 4096).unwrap();
    assert_eq!(block.as_ptr() as usize % 4096, 0);
    core::ptr::write_volatile(block.as_mut_ptr(), 0x5a);
    core::ptr::write_volatile(block.as_mut_ptr().add(4095), 0xa5);
    assert_eq!(core::ptr::read_volatile(block.as_ptr()), 0x5a);
    assert_eq!(core::ptr::read_volatile(block.as_ptr().add(4095)), 0xa5);
    assert_eq!(tag, b"Velix");
    assert!(heap.allocate(65536, 1).is_none());
    log(Info, "heap", format_args!("capacity=65536 payload={} remaining={} aligned=4096 rw=ok oom=rejected",
        tag.len() + block.len(), heap.remaining()));
    advance(&mut progress,Stage::Heap,"Kernel heap ready");
    // Exercise both allocators without dereferencing physical addresses.
    let before = frames.remaining;
    let mut samples: [&mut [u8]; 64] = core::array::from_fn(|i| {
        let bytes = heap.allocate(129 + i, 64).unwrap();
        assert_eq!(bytes.as_ptr() as usize % 64, 0);
        bytes.fill(i as u8 ^ 0xa5);
        bytes
    });
    for round in 0..256 {
        let i = round % samples.len();
        let data = &mut samples[i];
        let stamp = (round as u8).wrapping_add(1);
        core::ptr::write_volatile(data.as_mut_ptr(), stamp);
        frames.free_page(b).unwrap();
        assert_eq!(frames.remaining, before + 1);
        assert_eq!(frames.alloc_page(), Some(b));
        assert_eq!(frames.remaining, before);
        assert_eq!(core::ptr::read_volatile(data.as_ptr()), stamp);
        data[0] = i as u8 ^ 0xa5;
    }
    for (i, data) in samples.iter().enumerate() {
        assert!(data.iter().all(|&x| x == (i as u8 ^ 0xa5)));
    }
    assert_eq!(tag, b"Velix");
    assert_eq!((block[0], block[4095]), (0x5a, 0xa5));
    log(Info, "stress", format_args!("blocks={} cycles=256 integrity=ok remaining={}",
        samples.len(), heap.remaining()));
    if !frames.balanced(pages) || frames.remaining != pages - 2 || heap.remaining() != 45056 {
        log(Error, "boot", format_args!("Memory accounting mismatch pages={} free={} heap={}",
            pages, frames.remaining, heap.remaining()));
        serial(b"\r\nVEYRA_BOOT_ERROR MEMORY_ACCOUNTING\r\n");
        if let Some(s) = info.framebuffer { s.error("MEMORY ACCOUNTING"); }
        stop()
    }
    log(Info, "boot", format_args!("Memory checks passed: map frames heap"));
    advance(&mut progress,Stage::Verified,"Memory checks passed");
    let display = info.framebuffer.is_some();
    let used = pages - frames.remaining;
    log(Info, "pmm", format_args!("used={} free={} alloc={} release={}",
        used, frames.remaining, frames.allocations, frames.releases));
    log(
        Info,
        "memory",
        format_args!(
            "entries={} free_pages={}",
            memory.entries, memory.free_pages
        ),
    );
    log(
        Info,
        "memory",
        format_args!(
            "runs={} largest_pages={} start={:#x}",
            memory.runs, memory.largest_pages, memory.largest_start
        ),
    );
    log(
        Info,
        "memory",
        format_args!(
            "pages: reserved={} loader={} boot_services={} runtime={} acpi={} mmio={} unusable={}",
            memory.reserved,
            memory.loader,
            memory.services,
            memory.runtime,
            memory.acpi,
            memory.mmio,
            memory.unusable
        ),
    );
    serial(b"\r\nVEYRA_BOOTINFO_V2_OK\r\n");
    use core::arch::x86_64::{__cpuid, __cpuid_count, _xgetbv};
    let max = __cpuid(0).eax;
    let ext = __cpuid(0x80000000).eax;
    if max >= 1 {
        let f = __cpuid(1);
        let avx = f.ecx & (1 << 28) != 0;
        let osxsave = f.ecx & (1 << 27) != 0;
        let avx_active = avx && osxsave && (_xgetbv(0) & 6 == 6);
        let avx2 = max >= 7 && __cpuid_count(7, 0).ebx & (1 << 5) != 0;
        let nx = ext >= 0x80000001 && __cpuid(0x80000001).edx & (1 << 20) != 0;
        log(Info, "cpu", format_args!("SSE={} SSE2={} SSE3={} SSSE3={} SSE4.1={} SSE4.2={} AES={} NX={} AVX={} AVX2={} AVX_ACTIVE={} AVX2_ACTIVE={}",
            f.edx & (1<<25)!=0, f.edx & (1<<26)!=0, f.ecx & 1!=0,
            f.ecx & (1<<9)!=0, f.ecx & (1<<19)!=0, f.ecx & (1<<20)!=0,
            f.ecx & (1<<25)!=0, nx, avx, avx2, avx_active, avx2 && avx_active));
    }
    if ext >= 0x80000004 {
        let mut brand = [0u8; 48];
        for i in 0..3 {
            let b = __cpuid(0x80000002 + i as u32);
            for (j, v) in [b.eax,b.ebx,b.ecx,b.edx].iter().enumerate() {
                let p = i*16+j*4;
                brand[p..p+4].copy_from_slice(&v.to_le_bytes());
            }
        }
        log(Info,"cpu",format_args!("Model: {}",core::str::from_utf8(&brand).unwrap_or("UNKNOWN").trim_matches(char::from(0)).trim()));
    }
    let mut report = screen::BootSummary {
        completed: progress.completed(), mapped, pic_masked: master == 255 && slave == 255,
        display, memory_ok: true, exit_attempt: info.exit_attempt, free_pages: frames.remaining,
    };
    if let Some(s) = info.framebuffer {
        let (format, pitch) = s.format();
        log(
            Info,
            "display",
            format_args!("format={} pitch_pixels={}", format, pitch),
        );
        s.draw(&hw, &report);
        log(Info,"display",format_args!("hardware cpu=[{}] board=[{}] ram_KiB={:?}",
            hw.cpu.value(), hw.board.value(), hw.kib));
        log(Info, "display", format_args!("Framebuffer ready"));
        serial(b"\r\nVEYRA_FRAMEBUFFER_OK\r\n");
    } else {
        log(Warn, "display", format_args!("No supported framebuffer"));
        serial(b"\r\nVEYRA_NO_FRAMEBUFFER\r\n");
    }
    advance(&mut progress,Stage::Display,"Display checked");
    assert!(progress.complete());
    report.completed = progress.completed();
    let hz = TSC_HZ.load(Ordering::Acquire);
    let timing = progress.timing();
    if let Some((stages,total)) = timing {
        for (stage,delta) in init::ORDER.into_iter().zip(stages) {
            log(Info,"boot-time",format_args!("stage={:?} ticks={} ns={:?}",
                stage,delta,init::ticks_to_ns(delta,hz)));
        }
        log(Info,"boot-time",format_args!("total_ticks={} hz={} total_ns={:?}",
            total,hz,init::ticks_to_ns(total,hz)));
    } else {
        log(Warn,"boot-time",format_args!("Timing unavailable: missing or regressing TSC"));
    }
    if let Some(s) = info.framebuffer {
        s.finish_progress(&report);
        s.draw_boot_time(timing.map(|(_,total)| total), timing.and_then(|(_,total)| init::ticks_to_ns(total,hz)));
    }
    log(Info, "init", format_args!(
        "stages=7/7 memory=ok mappings={}/2 display={} clock={} pic_masked={}",
        mapped, if display { "ready" } else { "absent" },
        if TSC_HZ.load(Ordering::Acquire) > 0 { "ns" } else { "ticks" },
        master == 255 && slave == 255));
    log(Info,"startup",format_args!("milestone=2 status={} stages={}/7 memory={} mappings={}/2 pic_masked={} display={} exit_attempt={} free_pages={}",
        report.status(),report.completed,report.memory_ok,report.mapped,report.pic_masked,report.display,report.exit_attempt,report.free_pages));
    serial(b"\r\nVEYRA_PART00054_READY\r\n");
    log(Info, "kernel", format_args!("Boot test complete"));
    serial(b"\r\nVEYRA_KERNEL_BOOT_OK\r\n");
    stop()
}

unsafe fn cmos(reg:u8)->u8 {
    out(0x70,reg|0x80);
    let v:u8;
    asm!("in al, dx",in("dx") 0x71u16,out("al") v);
    v
}
unsafe fn rtc_sample()->Option<[u8;7]> {
    for _ in 0..100000 {
        if cmos(10)&128==0 {
            let a=[cmos(0),cmos(2),cmos(4),cmos(7),cmos(8),cmos(9),cmos(11)];
            if cmos(10)&128==0 {return Some(a)}
        }
    }
    None
}
unsafe fn clock_info(){
    let mut stable=None;
    for _ in 0..8 {
        if let (Some(a),Some(b))=(rtc_sample(),rtc_sample()) {
            if a==b {stable=Some(a);break}
        }
    }
    out(0x70,0);
    if let Some(a)=stable {
        let binary=a[6]&4!=0;
        let decode=|v:u8| if binary {v} else {(v>>4)*10+(v&15)};
        let mut hour=decode(a[2]&127);
        if a[6]&2==0 {hour=hour%12+if a[2]&128!=0 {12}else{0};}
        let (sec,min,day,month,year)=(decode(a[0]),decode(a[1]),decode(a[3]),decode(a[4]),decode(a[5]));
        if sec<60 && min<60 && hour<24 && (1..=31).contains(&day) && (1..=12).contains(&month) && year<100 {
            log(Info,"rtc",format_args!("RTC valid year2={:02} month={:02} day={:02} time={:02}:{:02}:{:02}",year,month,day,hour,min,sec));
        } else {log(Warn,"rtc",format_args!("RTC invalid fields"));}
    } else {log(Warn,"rtc",format_args!("RTC unstable"));}
    if core::arch::x86_64::__cpuid(1).edx & (1<<4)!=0 {
        let (lo,hi):(u32,u32);
        asm!("rdtsc",out("eax") lo,out("edx") hi,options(nomem,nostack,preserves_flags));
        let ext=core::arch::x86_64::__cpuid(0x80000000).eax;
        let invariant=ext>=0x80000007 && core::arch::x86_64::__cpuid(0x80000007).edx & (1<<8)!=0;
        log(Info,"clock",format_args!("TSC={} invariant={}",((hi as u64)<<32)|lo as u64,invariant));
    }
}

use core::sync::atomic::{AtomicU64, Ordering};
static TSC_START: AtomicU64 = AtomicU64::new(0);
static TSC_HZ: AtomicU64 = AtomicU64::new(0);
static LAST_NS: AtomicU64 = AtomicU64::new(0);
fn ticks()->u64 {
    let (lo,hi):(u32,u32);
    unsafe { asm!("lfence","rdtsc","lfence",out("eax") lo,out("edx") hi,options(nostack,preserves_flags)); }
    ((hi as u64)<<32)|lo as u64
}
fn monotonic_ns()->Option<u64> {
    let hz=TSC_HZ.load(Ordering::Acquire);
    if hz==0 {return None}
    let delta=ticks().saturating_sub(TSC_START.load(Ordering::Relaxed));
    let ns=((delta as u128)*1_000_000_000/hz as u128).min(u64::MAX as u128) as u64;
    Some(LAST_NS.fetch_max(ns,Ordering::Relaxed).max(ns))
}
unsafe fn monotonic_init(){
    use core::arch::x86_64::{__cpuid,__cpuid_count};
    if __cpuid(1).edx & (1<<4)==0 {return}
    let max=__cpuid(0).eax;
    let mut hz=0u64;
    if max>=0x15 {
        let r=__cpuid_count(0x15,0);
        if r.eax!=0 && r.ebx!=0 && r.ecx!=0 {hz=(r.ecx as u64)*(r.ebx as u64)/(r.eax as u64);}
    }
    TSC_START.store(ticks(),Ordering::Relaxed);
    TSC_HZ.store(hz,Ordering::Release);
    if let Some(a)=monotonic_ns(){
        let b=monotonic_ns().unwrap_or(a);
        log(Info,"monotonic",format_args!("source=CPUID15 hz={} ns={} nondecreasing={}",hz,b,b>=a));
    }else{
        log(Warn,"monotonic",format_args!("source=raw-tsc frequency unavailable; nanoseconds disabled"));
    }
}
