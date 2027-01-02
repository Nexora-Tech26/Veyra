#![no_std]
#![no_main]
mod boot;
mod entry;
mod loader;
mod stack;
mod resources;
mod image;
mod pe;
mod protect;
mod pte;
mod arena;
mod fresh;
mod audit;
mod fbmap;
mod mtrr;
mod alias;
mod ramcache;
mod transition;
mod continuity;
mod guard;
mod trampoline;
mod smp;
mod activation;
mod recovery;
mod recovery_stack;
mod alternate;
mod switchplan;
mod switch_executor;
static HANDOFF: entry::Storage<{boot::HANDOFF_SIZE}> = entry::Storage::new();
mod acpi;
mod init;
use init::Stage;
mod heap;

#[repr(align(4096))]
struct HeapStorage([u8; 65536]);
static mut EARLY_HEAP: HeapStorage = HeapStorage([0; 65536]);
static mut PAGE_TABLE_ARENA: arena::Arena = arena::Arena::new();
static mut RECOVERY_STACK: recovery_stack::Storage = recovery_stack::Storage::new();
static mut RECOVERY_SLOT: recovery::Slot = recovery::Slot::new();
mod paging;
mod fault;
mod logger;
use logger::{log, Level::*};
mod screen;
static mut DISPLAY: Option<screen::Screen> = None;
use core::{arch::asm, panic::PanicInfo};

// Architectural MSR index; independent of the Veyra release number.
const IA32_EFER_MSR: u32 = 0xc000_0080;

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

// AMD64 Microsoft x64 ABI: RCX=address, RDX=byte count, R8=entry ABI.
// This is a fixed, non-returning entry point independent of Rust type layouts.
#[no_mangle]
#[inline(never)]
pub unsafe extern "win64" fn velix_entry(address: u64, size: u64, version: u64) -> ! {
    // Start measuring immediately on entry to the kernel, following ExitBootServices.
    let has_tsc = core::arch::x86_64::__cpuid(1).edx & (1 << 4) != 0;
    let sample = || has_tsc.then(ticks);
    let mut progress = init::Progress::new(sample());
    fault::install();
    let bounds=stack::bounds().unwrap_or_else(|e| kernel_stack_error(e));
    let entry_rsp=stack::rsp();
    if let Err(e)=bounds.check_live(entry_rsp).and_then(|_|stack::check_guard()) {
        kernel_stack_error(e)
    }
    log(Info,"stack",format_args!("kernel_rsp={:#x} base={:#x} top={:#x} guard=ok aligned=true",entry_rsp,bounds.base,bounds.top));
    let wire = match HANDOFF.receive(address,size,version) {
        Ok(wire) => wire,
        Err(e) => {
            log(Error,"entry",format_args!("Rejected entry: {:?}",e));
            if let Some(s) = DISPLAY { s.error("KERNEL ENTRY ERROR"); }
            serial(b"VEYRA_BOOT_ERROR ENTRY_ABI\r\n");
            stop()
        }
    };
    // The full static buffer was zero-initialized before UEFI wrote a prefix
    // and is no longer writable by firmware after successful exit. Trust only
    // this local storage, not an address supplied by the handoff header.
    let backing = core::slice::from_raw_parts(core::ptr::addr_of!(loader::BUFFER).cast::<u8>(),boot::CAPACITY);
    // Retain the same-image GOP capture as the trust anchor for the wire range.
    let framebuffer = match screen::Screen::decode_wire(&wire[boot::FRAMEBUFFER_OFFSET..boot::IMAGE_OFFSET],DISPLAY) {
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
    let extent=image::Image::decode(&wire[boot::IMAGE_OFFSET..boot::MP_OFFSET]).unwrap_or_else(|e|image_error(e));
    if let Err(e)=extent.check_retained(|base,bytes|info.check_retained_range(base,bytes).is_ok()) {
        image_error(e)
    }
    let kernel_ip=velix_entry as *const () as u64;
    let loader_ip=loader::efi_main as *const () as u64;
    if !extent.contains(kernel_ip,1) || !extent.contains(loader_ip,1) { image_error(image::Error::OutsideImage); }
    // The image must retain both immutable storage ranges outside of the
    // conventional-memory allocator before any kernel initialization begins.
    if let Err(e) = info.check_retained_range(address,size) {
        log(Error,"entry",format_args!("Rejected entry backing: {:?}",e));
        if let Some(s) = framebuffer { s.error("KERNEL ENTRY ERROR"); }
        serial(b"VEYRA_BOOT_ERROR ENTRY_ABI\r\n");
        stop()
    }
    if info.check_retained_range(bounds.base,stack::BYTES).is_err() {
        kernel_stack_error(stack::Error::Range)
    }
    // Register the exact backing allocations, including the slot state and
    // fatal exception resources, before advancing kernel startup.
    use resources::{Kind,Spec};
    let (entry_base,entry_bytes)=HANDOFF.extent();
    let [emergency,idt,gdt,tss]=fault::resource_specs();
    let mut specs=[
        Spec::new(Kind::Map,backing.as_ptr() as u64,backing.len() as u64),
        Spec::new(Kind::Entry,entry_base,entry_bytes),
        Spec::new(Kind::Stack,bounds.base,stack::BYTES),
        Spec::new(Kind::Heap,core::ptr::addr_of!(EARLY_HEAP) as u64,core::mem::size_of::<HeapStorage>() as u64),
        emergency,idt,gdt,tss,
        Spec::new(Kind::PageTables,core::ptr::addr_of!(PAGE_TABLE_ARENA) as u64,arena::BYTES),
        Spec::new(Kind::Recovery,core::ptr::addr_of!(RECOVERY_SLOT) as u64,recovery::PAGE),
        Spec::new(Kind::RecoveryStack,core::ptr::addr_of!(RECOVERY_STACK) as u64,recovery_stack::BYTES),
    ];
    // Negative image changes registry metadata only, never actual pointers.
    if cfg!(feature="test-resource-overlap") { specs[3].base=specs[2].base; }
    let layout=resources::Layout::new(specs).unwrap_or_else(|e| resource_error(e));
    if let Err(e)=layout.check_retained(|base,bytes|info.check_retained_range(base,bytes).is_ok()) {
        resource_error(e)
    }
    for r in layout.ranges() {
        log(Info,"resources",format_args!("region={} start={:#x} end={:#x} bytes={} alignment={} owner=image-static",
            r.kind.label(),r.start,r.end,r.bytes(),r.kind.alignment()));
    }
    log(Info,"resources",format_args!("retention=ok regions={} bytes={} overlaps=none",layout.ranges().len(),layout.bytes()));
    // The full page union includes slack and shared-page padding, not only
    // the exact registered object bytes. Re-check each merged extent.
    let reservations=layout.reservations().unwrap_or_else(|e|resource_error(e));
    if let Err(e)=reservations.check_retained(|base,bytes|info.check_retained_range(base,bytes).is_ok()) {
        resource_error(e)
    }
    for r in reservations.ranges() {
        log(Info,"reservations",format_args!("range start={:#x} end={:#x} pages={}",r.start,r.end,r.pages()));
    }
    if layout.ranges().iter().any(|r|!extent.contains(r.start,r.bytes()))
        || reservations.ranges().iter().any(|r|!extent.contains_page(r.start)||r.end>extent.page_end()) {
        image_error(image::Error::OutsideImage)
    }
    let protected_pages=reservations.pages();
    log(Info,"image",format_args!("validated base={:#x} end={:#x} page_end={:#x} bytes={} pages={} object_pages={} additional_pages={} loader_ip={:#x} kernel_ip={:#x} retained=true",
        extent.base(),extent.end(),extent.page_end(),extent.bytes(),extent.pages(),protected_pages,extent.pages()-protected_pages,loader_ip,kernel_ip));
    log(Info,"reservations",format_args!("merged={} unique_pages={} duplicate_claims={} reserved_bytes={} slack_bytes={} retained=true",
        reservations.ranges().len(),protected_pages,reservations.duplicate_claims(),protected_pages*resources::PAGE,
        protected_pages*resources::PAGE-layout.bytes()));
    log(Info,"entry",format_args!("entry_wire=ok addr={:#x} bytes={} version={} abi=win64 storage=image-static consumed",address,size,version));
    log(Info,"handoff",format_args!("abi={} header_bytes={} map_bytes={} stride={} descriptor_version={} checksum={:#010x} exit_attempt={} map_addr={:#x} capacity={} owner=image-static verified",
        boot::HANDOFF_ABI,boot::HANDOFF_SIZE,info.map.len(),info.stride,info.descriptor_version,info.checksum,info.exit_attempt,info.map.as_ptr() as u64,backing.len()));
    let mp_checksum_at=boot::MP_OFFSET+boot::mp::CHECKSUM;
    let mp_receipt=u32::from_le_bytes(wire[mp_checksum_at..mp_checksum_at+4].try_into().unwrap());
    log(Info,"mp",format_args!("decoded state={} status={:#x} total={} enabled={} who={} bytes={} checksum={:#010x}",
        info.mp.state,info.mp.status,info.mp.total,info.mp.enabled,info.mp.who,boot::mp::BYTES,mp_receipt));
    for (i,p) in info.mp.records().iter().enumerate(){
        log(Info,"mp",format_args!("decoded index={} id={} flags={:#x}",i,p.id,p.flags));
    }
    let fw=&info.firmware;
    log(Info,"handoff",format_args!("firmware_wire=ok bytes={} vendor_bytes={} revision={:#010x} tables={} acpi_guid={} rsdp={:#x} smbios_guid={} entry={:#x}",
        boot::FIRMWARE_BYTES,fw.vendor_len(),fw.revision,fw.tables,fw.system.acpi.0,fw.system.acpi.1,fw.system.smbios.0,fw.system.smbios.1));
    if let Some(s) = info.framebuffer {
        let (w,h,pitch,len)=s.geometry();
        let (format,_)=s.format();
        log(Info,"handoff",format_args!("framebuffer_wire=ok bytes={} width={} height={} pitch={} format={} used_bytes={}",screen::WIRE_BYTES,w,h,pitch,format,len));
        let (base,used,aperture)=s.aperture();
        log(Info,"handoff",format_args!("gop_capture base={:#x} used_bytes={} aperture_bytes={} trusted=true",base,used,aperture));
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
    asm!("rdmsr", in("ecx") IA32_EFER_MSR, out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags));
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
    // Reject rather than silently clip a free plan that aliases any live
    // registered object. No physical frames or heap blocks have been issued.
    let free_plan=memory.plan.regions().iter().map(|r|(r.start,r.end));
    let injected=cfg!(feature="test-resource-free").then_some((bounds.base,bounds.base+4096));
    if let Err(e)=layout.check_free(free_plan.chain(injected)) {
        resource_error(e)
    }
    // Independently check the merged page inventory against the entire
    // free-frame plan. The isolated test injects a page only at this gate.
    let first_reserved=reservations.ranges()[0].start;
    let injected_page=cfg!(feature="test-reservation-free").then_some((first_reserved,first_reserved+resources::PAGE));
    if let Err(e)=reservations.check_free(memory.plan.regions().iter().map(|r|(r.start,r.end)).chain(injected_page)) {
        resource_error(e)
    }
    // Check whole-image pages independently, including executable code and
    // all data outside the registered static objects.
    let injected_image=cfg!(feature="test-image-free").then_some((extent.base(),extent.base()+image::PAGE));
    if let Err(e)=extent.check_free(memory.plan.regions().iter().map(|r|(r.start,r.end)).chain(injected_image)) {
        image_error(e)
    }
    log(Info,"image",format_args!("free_plan=ok pages={}",extent.pages()));
    log(Info,"reservations",format_args!("free_plan=ok protected_pages={}",protected_pages));
    log(Info,"resources",format_args!("free_plan=ok regions={} protected={} bytes={}",memory.plan.regions().len(),layout.ranges().len(),layout.bytes()));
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
    let mut cpu_inventory=smp::Inventory::new();
    let mut cpu_roots_ok=false;
    let mut cpu_root_count=0usize;
    let mut cpu_madt=0u64;
    match acpi::inspect(t.acpi.1, info.map, info.stride) {
        Ok(root) => { log(Info, "acpi", format_args!(
            "RSDP revision={} checksums=ok rsdt={:#x} xsdt={:#x}",
            root.revision, root.rsdt, root.xsdt));
            cpu_roots_ok=true;
            let mut found = false;
            let mut power_found = false;
            let mut timer_found = false;
            for (name, addr, width) in [("XSDT", root.xsdt, 8), ("RSDT", root.rsdt as u64, 4)] {
                if addr == 0 { continue; }
                cpu_root_count+=1;
                match acpi::scan(addr, width, info.map, info.stride) {
                    Ok(tables) => { log(Info, "acpi", format_args!(
                        "{} entries={} rejected={} MADT={:#x} FADT={:#x} HPET={:#x}",
                        name, tables.count, tables.rejected, tables.madt, tables.fadt, tables.hpet));
                        let valid=tables.madt!=0&&tables.madt_count==1&&tables.rejected==0&&
                            (cpu_madt==0||cpu_madt==tables.madt);
                        if !valid{cpu_roots_ok=false;}
                        if cpu_madt==0{cpu_madt=tables.madt;}
                        log(Info,"cpu-topology",format_args!("root name={} madt={:#x} copies={} rejected={} valid={}",
                            name,tables.madt,tables.madt_count,tables.rejected,valid));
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
                    Err(reason) => {
                        cpu_roots_ok=false;
                        log(Warn,"cpu-topology",format_args!("root name={} unavailable",name));
                        log(Warn, "acpi", format_args!("{} skipped: {}", name, reason));
                    },
                }
            }
        },
        Err(reason) => log(Warn, "acpi", format_args!("RSDP skipped: {}", reason)),
    }
    cpu_roots_ok&=cpu_root_count!=0&&cpu_madt!=0;
    log(Info,"cpu-topology",format_args!("roots checked={} selected={:#x} valid={}",cpu_root_count,cpu_madt,cpu_roots_ok));
    if cpu_madt!=0{
        match acpi::madt_cpu_records(cpu_madt,info.map,info.stride,|kind,uid,id,flags|{
            log(Info,"cpu-topology",format_args!("record kind={} uid={} id={} flags={:#x} injected=false",kind,uid,id,flags));
            cpu_inventory.add(smp::Entry{kind,uid,id,flags});
        }){
            Ok(n)=>{cpu_inventory.complete=n==cpu_inventory.entries().len();
                log(Info,"cpu-topology",format_args!("census records={} complete={} valid={}",n,cpu_inventory.complete,!cpu_inventory.invalid));},
            Err(e)=>log(Warn,"cpu-topology",format_args!("census unavailable: {}",e)),
        }
    }
    advance(&mut progress,Stage::Map,"Memory map validated");
    let mut mapped = 0u8;
    // The inherited UEFI identity map must still be active. Restrict reads
    // to RAM descriptors in the validated map, excluding MMIO and holes.
    let read_entry = |addr: u64| {
        paging::table_frame_kind(info.map,info.stride,addr).ok()
            .map(|_|core::ptr::read_volatile(addr as *const u64))
    };
    let five = cr4 & (1 << 12) != 0;
    let sp: u64;
    asm!("mov {}, rsp", out(reg) sp, options(nomem, nostack, preserves_flags));
    for (name, va) in [("code", velix_entry as *const () as u64), ("stack", sp)] {
        match paging::translate(cr3, five, va, read_entry) {
            Some((pa, size)) if pa==va => { mapped += 1; log(Info, "paging", format_args!(
                "{} va={:#x} pa={:#x} size={} levels={}", name, va, pa, size, if five {5} else {4})); },
            _ => log(Warn, "paging", format_args!("{} unavailable or not identity-mapped", name)),
        }
    }
    // Verify every page of the dedicated stack in the inherited address
    // space before physical frame allocation. Guard pages are still mapped.
    let stack_coverage=paging::identity_range(bounds.base,bounds.top,|va|paging::translate(cr3,five,va,read_entry))
        .unwrap_or_else(|_|kernel_stack_error(stack::Error::Range));
    log(Info,"stack",format_args!("identity_pages={}/{} retained=true",stack_coverage.pages(),stack::BYTES/4096));
    // Check the whole retained image before creating the physical frame
    // allocator. Each translation walks the inherited tables read-only.
    // CI injects a missing/aliased last-page result without modifying a PTE.
    let last_page=extent.page_end()-image::PAGE;
    let mut table_frames=paging::TableFrames::new();
    let root=paging::root_frame(cr3);
    let coverage=paging::identity_range(extent.base(),extent.page_end(),|va|{
        let translated=paging::translate(cr3,five,va,|addr|{
            let kind=paging::table_frame_kind(info.map,info.stride,addr)
                .unwrap_or_else(|e|table_inventory_error(e));
            // CI-only ownership conflict at the actual root, before reading.
            let reported=if cfg!(feature="test-table-ownership") && addr&!4095==root { 7 } else { kind };
            table_frames.observe(addr,reported).unwrap_or_else(|e|table_inventory_error(e));
            Some(core::ptr::read_volatile(addr as *const u64))
        });
        if va==last_page {
            if cfg!(feature="test-image-map-missing") { return None; }
            if cfg!(feature="test-image-map-alias") {
                return translated.map(|(_,size)|(va-image::PAGE,size));
            }
        }
        translated
    }).unwrap_or_else(|e|image_mapping_error(e));
    assert_eq!(coverage.pages(),extent.pages());
    log(Info,"paging",format_args!("image start={:#x} end={:#x} identity_pages={}/{} leaf4k={} leaf2m={} leaf1g={} levels={} retained=true",
        extent.base(),extent.page_end(),coverage.pages(),extent.pages(),coverage.leaf4k,coverage.leaf2m,coverage.leaf1g,if five {5} else {4}));
    // Check table pages independently from the image reservation and all
    // free-frame regions. Only the image translation paths were visited.
    assert!(table_frames.contains(root));
    for f in table_frames.frames() {
        if extent.contains_page(f.base) { table_inventory_error(paging::TableError::InImage(f.base)); }
        log(Info,"paging",format_args!("table_frame base={:#x} uefi_type={}",f.base,f.kind));
    }
    let levels=if five {5} else {4};
    assert_eq!(table_frames.reads(),levels*coverage.leaf4k+(levels-1)*coverage.leaf2m+(levels-2)*coverage.leaf1g);
    log(Info,"paging",format_args!("table_inventory root={:#x} frames={} entry_reads={} bytes={} scope=image retained=true",
        root,table_frames.frames().len(),table_frames.reads(),table_frames.frames().len()*4096));
    let injected_table=cfg!(feature="test-table-free").then_some((root,root+4096));
    table_frames.check_free(memory.plan.regions().iter().map(|r|(r.start,r.end)).chain(injected_table))
        .unwrap_or_else(|e|table_inventory_error(e));
    log(Info,"paging",format_args!("table_free_plan=ok frames={}",table_frames.frames().len()));
    // Census all present branches, not merely those reached by image
    // translations. Ownership is checked before any frame is scanned.
    // Static storage keeps the bounded 8192-frame census off the stack.
    // Interrupts are disabled, and only the BSP reaches this boot phase.
    static mut HIERARCHY_STORAGE:paging::Hierarchy=paging::Hierarchy::new();
    let hierarchy=&mut *core::ptr::addr_of_mut!(HIERARCHY_STORAGE);
    hierarchy.scan(cr3,five,
        |base|paging::table_frame_kind(info.map,info.stride,base),
        |addr|{
            let entry=core::ptr::read_volatile(addr as *const u64);
            // Isolated CI variant changes only the returned value of an
            // otherwise real read at the last root entry.
            if cfg!(feature="test-hierarchy-link") && addr==root+4088 { Some(129) } else { Some(entry) }
        }).unwrap_or_else(|e|hierarchy_error(e));
    for f in table_frames.frames() {
        if !hierarchy.frames().iter().any(|n|n.base==f.base && n.kind==f.kind) {
            hierarchy_error(paging::HierarchyError::MissingImageFrame(f.base));
        }
    }
    for f in hierarchy.frames() {
        if extent.contains_page(f.base) { hierarchy_error(paging::TableError::InImage(f.base).into()); }
        log(Info,"paging",format_args!("hierarchy_frame base={:#x} uefi_type={} level={}",f.base,f.kind,f.level));
    }
    let hs=hierarchy.stats;
    let full_count=hierarchy.frames().len();
    assert_eq!(hs.slots,full_count as u64*512);
    assert_eq!(hs.links,full_count as u64-1+hs.shared);
    assert_eq!(hs.slots,hs.absent+hs.links+hs.leaf4k+hs.leaf2m+hs.leaf1g);
    log(Info,"paging",format_args!("hierarchy root={:#x} frames={} image_frames={} extra={} slots={} absent={} links={} shared={} leaf4k={} leaf2m={} leaf1g={} bytes={} levels={} retained=true",
        root,full_count,table_frames.frames().len(),full_count-table_frames.frames().len(),hs.slots,hs.absent,hs.links,hs.shared,
        hs.leaf4k,hs.leaf2m,hs.leaf1g,full_count*4096,levels));
    let injected_hierarchy=if cfg!(feature="test-hierarchy-free") {
        let f=hierarchy.frames().iter().find(|f|!table_frames.contains(f.base))
            .unwrap_or_else(||hierarchy_error(paging::HierarchyError::NoExtraFrame));
        Some((f.base,f.base+4096))
    } else { None };
    hierarchy.check_free(memory.plan.regions().iter().map(|r|(r.start,r.end)).chain(injected_hierarchy))
        .unwrap_or_else(|e|hierarchy_error(e.into()));
    log(Info,"paging",format_args!("hierarchy_free_plan=ok frames={}",full_count));
    // Inspect permissions on every image subpage without touching CR3/PTEs.
    let flags:u64;
    asm!("pushfq","pop {}",out(reg) flags,options(preserves_flags));
    let controls=paging::Controls::from_registers(cr0,cr4,efer,flags);
    log(Info,"paging",format_args!("permission_controls wp={} nxe={} smep={} smap={} ac={} pke={} pks={} rflags={:#x}",
        controls.wp,controls.nxe,controls.smep,controls.smap,controls.ac,controls.pke,controls.pks,flags));
    let heap_base=core::ptr::addr_of!(EARLY_HEAP) as u64;
    let heap_end=heap_base+core::mem::size_of::<HeapStorage>() as u64;
    let ps=paging::audit_permissions(extent.base(),extent.page_end(),controls,|va|{
        let mut m=paging::translate_flags(cr3,five,va,read_entry)?;
        // Separate negative variants substitute only lookup results.
        if cfg!(feature="test-permission-code") && va==kernel_ip&!4095 {m.nx=true;}
        if cfg!(feature="test-permission-stack") && va==bounds.base {m.writable=false;}
        Some(m)
    },|va|paging::Required{
        execute:va==kernel_ip&!4095 || va==loader_ip&!4095,
        write:(bounds.base..bounds.top).contains(&va)||(heap_base..heap_end).contains(&va),
    }).unwrap_or_else(|e|permission_error(e));
    log(Info,"paging",format_args!("permissions pages={} pte_write={} user={} executable={} nx={} writable_executable={} supervisor_read={} supervisor_write={} supervisor_exec={} user_write={} user_exec={}",
        ps.pages,ps.pte_write,ps.user,ps.executable,ps.pages-ps.executable,ps.wx,ps.supervisor_read,ps.supervisor_write,ps.supervisor_exec,ps.user_write,ps.user_exec));
    log(Info,"paging",format_args!("permission_roles=ok code_pages={} data_pages={} stack_pages={} heap_pages={}",
        ps.code_pages,ps.data_pages,(bounds.top-bounds.base)/4096,(heap_end-heap_base)/4096));
    // Parsed header bytes are copied only after the entire image's identity
    // and ordinary access checks. Read only the first mapped header page,
    // never form a shared slice over live writable image objects.
    let header=extent.base();
    if extent.bytes()<4096 { section_error(pe::Error::Extent); }
    let h=paging::audit_permissions(header,header+4096,controls,
        |va|paging::translate_flags(cr3,five,va,read_entry),|_|paging::Required::default())
        .unwrap_or_else(|e|permission_error(e));
    if h.supervisor_read!=1 { section_error(pe::Error::MissingAccess(0)); }
    #[allow(unused_mut)]
    let mut header_copy=[0u8;4096];
    for (i,b) in header_copy.iter_mut().enumerate() {
        *b=core::ptr::read_volatile((header+i as u64) as *const u8);
    }
    #[cfg(feature="test-section-overlap")]
    pe::inject_overlap(&mut header_copy).unwrap_or_else(||section_error(pe::Error::Header));
    #[cfg(feature="test-section-resource")]
    pe::inject_readonly_data(&mut header_copy).unwrap_or_else(||section_error(pe::Error::Header));
    let sections=pe::Sections::parse(&header_copy,extent.bytes()).unwrap_or_else(|e|section_error(e));
    if u64::from(sections.entry_rva)!=loader_ip-header
        || !sections.contains_role(kernel_ip-header,1,pe::Role::Code) {
        section_error(pe::Error::Entry);
    }
    for r in layout.ranges() {
        if !sections.contains_role(r.start-header,r.bytes(),pe::Role::Data) {
            section_error(pe::Error::ResourceRole);
        }
    }
    for s in sections.sections() {
        log(Info,"pe",format_args!("section name={} rva={:#x} virtual_bytes={} raw_bytes={} page_end={:#x} flags={:#010x} role={}",
            s.name(),s.rva,s.virtual_bytes,s.raw_bytes,s.page_end,s.flags,s.role.label()));
    }
    log(Info,"pe",format_args!("validated sections={} image_bytes={} header_bytes={} entry_rva={:#x} entry_roles=ok resources={}",
        sections.sections().len(),sections.image_bytes,sections.header_bytes,sections.entry_rva,layout.ranges().len()));
    let stats=sections.audit(|rva|{
        let va=header+u64::from(rva);
        let s=paging::audit_permissions(va,va+4096,controls,
            |v|paging::translate_flags(cr3,five,v,read_entry),|_|paging::Required::default()).ok()?;
        Some(pe::Access{read:s.supervisor_read==1,write:s.supervisor_write==1,execute:s.supervisor_exec==1,user:s.user==1})
    }).unwrap_or_else(|e|section_error(e));
    let mut pages=0;let mut mismatches=0;
    for (role,s) in pe::Role::ALL.into_iter().zip(stats) {
        pages+=s.pages;mismatches+=s.mismatch;
        log(Info,"pe",format_args!("access role={} pages={} read={} write={} execute={} user={} excess_read={} excess_write={} excess_execute={} mismatch={}",
            role.label(),s.pages,s.read,s.write,s.execute,s.user,s.excess_read,s.excess_write,s.excess_execute,s.mismatch));
    }
    log(Info,"pe",format_args!("access_audit=ok pages={} mismatch={} policy=diagnostic",pages,mismatches));
    // Build the future kernel-image protection plan from the validated PE
    // roles. Header and read-only sections share the same target policy.
    let guard=guard::Guard::new(bounds.base,bounds.top,extent.base(),extent.page_end()).unwrap_or_else(|e|guard_error(e));
    let stack_resource=layout.ranges().iter().find(|r|r.kind==Kind::Stack).unwrap();
    guard.ownership((stack_resource.start,stack_resource.end),
        info.check_retained_range(guard.base(),stack::BYTES).is_ok(),(guard.base()..guard.top()).step_by(4096).all(|p|reservations.contains_page(p)),
        layout.ranges().iter().filter(|r|r.kind!=Kind::Stack).map(|r|(r.start,r.end)),
        memory.plan.regions().iter().map(|r|(r.start,r.end))).unwrap_or_else(|e|guard_error(e));
    let recovery_stack_ptr=core::ptr::addr_of_mut!(RECOVERY_STACK);
    let rs=layout.ranges().iter().find(|r|r.kind==Kind::RecoveryStack).unwrap();
    let recovery_guard=guard::Guard::recovery(rs.start,rs.end,extent.base(),extent.page_end()).unwrap_or_else(|_|recovery_stack_error(recovery_stack::Error::Geometry));
    recovery_guard.ownership((rs.start,rs.end),
        info.check_retained_range(rs.start,rs.bytes()).is_ok(),(rs.start..rs.end).step_by(4096).all(|p|reservations.contains_page(p)),
        layout.ranges().iter().filter(|r|r.kind!=Kind::RecoveryStack).map(|r|(r.start,r.end)),
        memory.plan.regions().iter().map(|r|(r.start,r.end))).unwrap_or_else(|_|recovery_stack_error(recovery_stack::Error::Ownership));
    let pe_target=|va:u64|{
        let rva=u32::try_from(va.checked_sub(header)?).ok()?;
        if rva>=sections.image_bytes {return None;}
        Some(match sections.page_role(rva) {
            pe::Role::Header|pe::Role::ReadOnly=>protect::Policy::ReadOnly,
            pe::Role::Code=>protect::Policy::ReadExecute,
            pe::Role::Data=>protect::Policy::ReadWrite,
            pe::Role::Gap=>protect::Policy::Unmapped,
        })
    };
    // Override exactly one page of the underlying validated writable PE
    // stack range. The physical ownership/retention plan is unchanged.
    if pe_target(guard.base())!=Some(protect::Policy::ReadWrite){guard_error(guard::Error::Policy);}
    let inherited_guard=paging::translate_flags(cr3,five,guard.base(),read_entry).unwrap_or_else(||guard_error(guard::Error::Inherited));
    let inherited_access=paging::audit_permissions(guard.base(),guard.end(),controls,
        |v|paging::translate_flags(cr3,five,v,read_entry),|_|paging::Required{execute:false,write:true})
        .unwrap_or_else(|_|guard_error(guard::Error::Inherited));
    if inherited_guard.physical!=guard.base()||inherited_access.supervisor_read!=1||inherited_access.supervisor_write!=1{
        guard_error(guard::Error::Inherited);
    }
    stack::check_guard().unwrap_or_else(|_|guard_error(guard::Error::Inherited));
    log(Info,"guard",format_args!("policy base={:#x} end={:#x} stack_top={:#x} usable_pages={} old_pa={:#x} old_leaf_size={} pe=rw target=none retained=true reserved=true pmm_excluded=true exclusive=true canary=ok active=false",
        guard.base(),guard.end(),guard.top(),guard.usable_pages(),inherited_guard.physical,inherited_guard.size));
    for va in (rs.start..rs.end).step_by(4096){
        let old=paging::translate_flags(cr3,five,va,read_entry).unwrap_or_else(||recovery_stack_error(recovery_stack::Error::Mapping));
        let access=paging::audit_permissions(va,va+4096,controls,
            |v|paging::translate_flags(cr3,five,v,read_entry),|_|paging::Required{execute:false,write:true})
            .unwrap_or_else(|_|recovery_stack_error(recovery_stack::Error::Mapping));
        if pe_target(va)!=Some(protect::Policy::ReadWrite)||old.physical!=va||
            access.supervisor_read!=1||access.supervisor_write!=1{recovery_stack_error(recovery_stack::Error::Mapping);}
        log(Info,"recovery-stack",format_args!("inherited va={:#x} pa={:#x} leaf={} rw=true",va,old.physical,old.size));
    }
    recovery_stack::Storage::initialize(recovery_stack_ptr).unwrap_or_else(|e|recovery_stack_error(e));
    log(Info,"recovery-stack",format_args!("policy base={:#x} floor={:#x} top={:#x} usable=15 retained=true reserved=true exclusive=true canary=ok active=false",
        recovery_guard.base(),recovery_guard.end(),recovery_guard.top()));
    let target=|va:u64|{
        if guard.contains(va)||recovery_guard.contains(va){Some(protect::Policy::Unmapped)}else{pe_target(va)}
    };
    #[allow(unused_mut)]
    let mut protection=protect::Plan::build(header,extent.page_end(),target)
        .unwrap_or_else(|e|protection_error(e));
    #[cfg(feature="test-protection-hole")]
    protection.inject_hole();
    #[cfg(feature="test-protection-role")]
    protection.inject_executable_data().unwrap_or_else(|e|protection_error(e));
    let planned=protection.validate(header,extent.page_end(),target)
        .unwrap_or_else(|e|protection_error(e));
    protection.require(loader_ip,1,protect::Policy::ReadExecute).unwrap_or_else(|e|protection_error(e));
    protection.require(kernel_ip,1,protect::Policy::ReadExecute).unwrap_or_else(|e|protection_error(e));
    for r in layout.ranges() {
        if r.kind==Kind::Stack{
            protection.require(guard.base(),stack::GUARD_BYTES,protect::Policy::Unmapped).unwrap_or_else(|e|protection_error(e));
            protection.require(guard.end(),r.end-guard.end(),protect::Policy::ReadWrite).unwrap_or_else(|e|protection_error(e));
        }else if r.kind==Kind::RecoveryStack{
            protection.require(recovery_guard.base(),4096,protect::Policy::Unmapped).unwrap_or_else(|e|protection_error(e));
            protection.require(recovery_guard.end(),r.end-recovery_guard.end(),protect::Policy::ReadWrite).unwrap_or_else(|e|protection_error(e));
        }else{
            protection.require(r.start,r.bytes(),protect::Policy::ReadWrite).unwrap_or_else(|e|protection_error(e));
        }
    }
    for r in protection.ranges() {
        log(Info,"protection",format_args!("range start={:#x} end={:#x} pages={} policy={} leaf_permissions={:#018x}",
            r.start,r.end,r.pages(),r.policy.label(),r.policy.leaf_permissions()));
    }
    log(Info,"protection",format_args!("plan=ok ranges={} pages={} rx={} ro={} rw={} unmapped={} entry_points=2 resources={} supervisor_only=true wx=0 wp={} nxe={} applied=false",
        protection.ranges().len(),planned.pages,planned.rx,planned.ro,planned.rw,planned.unmapped,layout.ranges().len(),controls.wp,controls.nxe));
    // Encode and round-trip real image addresses using the CPU's physical
    // address width, not the maximal 52-bit architectural field alone.
    // These are fresh detached words: no writes to inherited tables.
    let pte_ext=core::arch::x86_64::__cpuid(0x80000000).eax;
    let addr_eax=if pte_ext>=0x80000008 {core::arch::x86_64::__cpuid(0x80000008).eax}else{0};
    let nx_edx=if pte_ext>=0x80000001 {core::arch::x86_64::__cpuid(0x80000001).edx}else{0};
    let nx_supported=nx_edx&(1<<20)!=0;
    let format=pte::Format::new(addr_eax as u8,nx_supported,controls.nxe).unwrap_or_else(|e|pte_error(e));
    log(Info,"pte",format_args!("format max_extended={:#x} addr_eax={:#010x} nx_edx={:#010x} physical_bits={} address_mask={:#018x} nx_supported={} nxe={}",
        pte_ext,addr_eax,nx_edx,format.bits(),format.address_mask(),nx_supported,controls.nxe));
    let mut image_digest=pte::Digest::new();
    let mut encoded=0u64;let mut present=0u64;
    for r in protection.ranges() {
        let permissions=r.policy.leaf_permissions();
        let mut digest=pte::Digest::new();
        let mut first=0;let mut last=0;
        for va in (r.start..r.end).step_by(4096) {
            let physical=if cfg!(feature="test-pte-width")&&va==header {
                1u64<<format.bits()
            } else if permissions==0 {0} else {va};
            let word=format.encode_leaf(physical,permissions).unwrap_or_else(|e|pte_error(e));
            let decoded=format.decode_leaf(word).unwrap_or_else(|e|pte_error(e));
            if decoded.physical!=physical||decoded.permissions!=permissions {
                pte_error(pte::Error::RoundTrip(va));
            }
            if va==r.start{first=word;}
            last=word;encoded+=1;present+=(word&1!=0) as u64;
            digest.observe(va,word);image_digest.observe(va,word);
        }
        log(Info,"pte",format_args!("leaf_range start={:#x} end={:#x} policy={} pages={} first={:#018x} last={:#018x} digest={:#018x}",
            r.start,r.end,r.policy.label(),r.pages(),first,last,digest.value()));
    }
    // Exercise non-leaf encodings on every real, already validated table
    // frame address. These are candidate link words, NOT the live links.
    let mut table_digest=pte::Digest::new();
    for (i,f) in hierarchy.frames().iter().enumerate() {
        let word=format.encode_table(f.base).unwrap_or_else(|e|pte_error(e));
        let checked=if cfg!(feature="test-pte-link")&&i==0 {word|(1<<7)}else{word};
        if format.decode_table(checked).unwrap_or_else(|e|pte_error(e))!=f.base {
            pte_error(pte::Error::RoundTrip(f.base));
        }
        table_digest.observe(f.base,checked);
    }
    log(Info,"pte",format_args!("encode=ok leaf_words={} present={} absent={} table_samples={} leaf_digest={:#018x} table_digest={:#018x} nonleaf_flags=0x3 active=false",
        encoded,present,encoded-present,full_count,image_digest.value(),table_digest.value()));
    // The new backing is inside the retained image. Validate every frame
    // completely before writing to any of them, including the final frame.
    let arena_span=arena::Span::new(core::ptr::addr_of!(PAGE_TABLE_ARENA) as u64)
        .unwrap_or_else(|e|arena_error(e));
    arena_span.check_free(memory.plan.regions().iter().map(|r|(r.start,r.end)))
        .unwrap_or_else(|e|arena_error(e));
    arena_span.validate(|va|{
        let m=paging::translate_flags(cr3,five,va,read_entry)?;
        let acc=paging::audit_permissions(va,va+arena::PAGE,controls,
            |v|paging::translate_flags(cr3,five,v,read_entry),|_|paging::Required::default()).ok()?;
        Some(arena::FrameCheck{
            physical:if cfg!(feature="test-arena-alias")&&va==arena_span.end()-arena::PAGE {va-arena::PAGE}else{m.physical},
            retained:extent.contains(va,arena::PAGE)&&info.check_retained_range(va,arena::PAGE).is_ok()&&reservations.contains_page(va),
            readable:acc.supervisor_read==1,writable:acc.supervisor_write==1,
            planned_rw:protection.require(va,arena::PAGE,protect::Policy::ReadWrite).is_ok(),
            inherited:hierarchy.contains(va)||table_frames.contains(va),
            encodable:format.encode_table(va).and_then(|w|format.decode_table(w)).is_ok_and(|v|v==va),
        })
    }).unwrap_or_else(|e|arena_error(e));
    log(Info,"arena",format_args!("validated base={:#x} end={:#x} pages={} bytes={} root_candidate={:#x} owner=image-static disjoint=true retained=true identity=true writable=true excluded=true",
        arena_span.base(),arena_span.end(),arena::CAPACITY,arena::BYTES,arena_span.base()));
    // Single BSP, interrupts masked. This allocation has never been live
    // as a page-table hierarchy and has passed every pre-write gate.
    let arena=&mut *core::ptr::addr_of_mut!(PAGE_TABLE_ARENA);
    arena.clear();
    #[cfg(feature="test-arena-dirty")]
    arena.inject_dirty();
    let zero_words=arena.verify_empty().unwrap_or_else(|e|arena_error(e));
    let cr3_after:u64;
    asm!("mov {}, cr3", out(reg) cr3_after,options(nomem,nostack,preserves_flags));
    if cr3_after!=cr3 {arena_error(arena::Error::ActiveRootChanged);}
    log(Info,"arena",format_args!("empty=ok words={} pages={} cr3_before={:#x} cr3_after={:#x} active=false",
        zero_words,arena::CAPACITY,cr3,cr3_after));
    // Build actual PML4/PML5 and lower tables only in the inactive arena.
    // The existing CPU mode determines the depth; the physical addresses
    // are identity mappings of the checked PE image, not firmware tables.
    let depth=if five {5}else{4};
    let limit=if cfg!(feature="test-fresh-capacity"){1}else{arena::CAPACITY};
    let mut fresh=fresh::Builder::new(arena,arena_span,format,depth,limit)
        .unwrap_or_else(|e|fresh_error(e));
    for r in protection.ranges(){
        let permissions=r.policy.leaf_permissions();
        if permissions==0{continue;}
        for va in (r.start..r.end).step_by(4096){
            fresh.map_identity(va,permissions).unwrap_or_else(|e|fresh_error(e));
        }
    }
    #[cfg(feature="test-fresh-alias")]
    fresh.inject_alias(header).unwrap_or_else(|e|fresh_error(e));
    // Walk the actual written arena for every planned page, including
    // nonpresent gaps, rather than trusting the original candidate words.
    let mut actual_digest=pte::Digest::new();
    let mut actual_present_digest=pte::Digest::new();
    let mut actual_present=0u64;let mut actual_absent=0u64;
    for r in protection.ranges(){
        let permissions=r.policy.leaf_permissions();
        for va in (r.start..r.end).step_by(4096){
            let found=fresh.lookup(va).unwrap_or_else(|e|fresh_error(e));
            let word=match found {
                None if permissions==0=>{actual_absent+=1;0},
                Some(leaf) if permissions!=0&&leaf.physical==va&&leaf.permissions==permissions=>{
                    actual_present+=1;
                    format.encode_leaf(leaf.physical,leaf.permissions).unwrap_or_else(|e|pte_error(e))
                },
                _=>fresh_error(fresh::Error::Readback(va)),
            };
            actual_digest.observe(va,word);
            if word!=0{actual_present_digest.observe(va,word);}
        }
    }
    let stats=fresh.summary().unwrap_or_else(|e|fresh_error(e));
    if actual_present!=present||actual_absent!=encoded-present||actual_digest.value()!=image_digest.value()
        ||stats.leaves as u64!=present||stats.links+1!=stats.frames{
        fresh_error(fresh::Error::Counts);
    }
    let cr3_after:u64;
    asm!("mov {}, cr3", out(reg) cr3_after,options(nomem,nostack,preserves_flags));
    if cr3_after!=cr3 {fresh_error(fresh::Error::ActiveRootChanged);}
    log(Info,"fresh",format_args!("built root={:#x} levels={} tables={} links={} leaves={} unused={} l1={} l2={} l3={} l4={} l5={} slots={} digest={:#018x} active=false",
        fresh.root(),depth,stats.frames,stats.links,stats.leaves,stats.unused,
        stats.levels[0],stats.levels[1],stats.levels[2],stats.levels[3],stats.levels[4],arena::CAPACITY*arena::WORDS,stats.digest));
    log(Info,"fresh",format_args!("readback=ok present={} absent={} digest={:#018x} cr3_before={:#x} cr3_after={:#x} image_only=true active=false",
        actual_present,actual_absent,actual_digest.value(),cr3,cr3_after));
    // Independent read-only audit from raw links, without using the
    // builder's table count, level array, or lookup routines. Test-only
    // mutations happen *after* the earlier successful builder readback.
    let candidate_root=fresh.root();
    #[cfg(feature="test-audit-extra")]
    {
        let extra=if header>arena::PAGE {arena::PAGE}else{extent.page_end()};
        fresh.map_identity(extra,protect::Policy::ReadOnly.leaf_permissions())
            .unwrap_or_else(|e|fresh_error(e));
        log(Info,"audit",format_args!("inject extra_va={:#x}",extra));
    }
    #[cfg(feature="test-audit-orphan")]
    {
        assert!(stats.unused>0);
        fresh.inject_orphan();
        log(Info,"audit",format_args!("inject orphan_frame={} slot={}",arena::CAPACITY-1,arena::WORDS-1));
    }
    let audited=audit::inspect(fresh.backing(),arena_span,candidate_root,format,depth,protection.ranges())
        .unwrap_or_else(|e|audit_error(e));
    if audited.frames!=stats.frames||audited.links!=stats.links||audited.leaves!=actual_present||
        audited.unused!=stats.unused||audited.levels!=stats.levels||
        audited.arena_digest!=stats.digest||audited.present_digest!=actual_present_digest.value()||audited.absent!=actual_absent||
        audited.rx!=planned.rx||audited.ro!=planned.ro||audited.rw!=planned.rw{
        audit_error(audit::Error::Counts);
    }
    let cr3_after_audit:u64;
    asm!("mov {}, cr3", out(reg) cr3_after_audit, options(nomem,nostack,preserves_flags));
    if cr3_after_audit!=cr3{audit_error(audit::Error::ActiveRootChanged);}
    log(Info,"audit",format_args!("census=ok root={:#x} levels={} tables={} links={} leaves={} unused={} zero_slots={} rx={} ro={} rw={} absent={} present_digest={:#018x} arena_digest={:#018x} exact=true raw=true cr3_before={:#x} cr3_after={:#x} active=false",
        candidate_root,depth,audited.frames,audited.links,audited.leaves,audited.unused,audited.zero_slots,
        audited.rx,audited.ro,audited.rw,audited.absent,audited.present_digest,audited.arena_digest,cr3,cr3_after_audit));
    let mut activation_audits=activation::PAGING;
    let mut audited_digest=audited.arena_digest;
    // Prepare device mapping prerequisites before extending the detached tables.
    // The dependency on the inherited framebuffer mapping remains explicit.
    // Retain a baseline of every inherited table word before the cache and
    // activation audits. Only hardware-maintained accessed/dirty bits are
    // masked; all non-A/D bits and physical slot addresses are hashed.
    let inherited_fingerprint=|inject:bool|{
        let mut d=pte::Digest::new();
        for f in hierarchy.frames(){
            for i in 0..512u64{
                let addr=f.base+i*8;
                let old=core::ptr::read_volatile(addr as *const u64);
                let mut word=old;
                if inject&&cfg!(feature="test-switchplan-inherited")&&f.base==hierarchy.frames().last().unwrap().base&&i==511{
                    word^=2;
                    log(Info,"switchplan",format_args!("inject inherited address={:#x} original={:#x} word={:#x}",addr,old,word));
                }
                d.observe(addr,word&!0x60);
            }
        }
        d.value()
    };
    let inherited_baseline=inherited_fingerprint(false);
    log(Info,"switchplan",format_args!("inherited baseline={:#018x} frames={} slots={} ignored_mask=0x60",inherited_baseline,full_count,full_count*512));
    let pat_supported=features.edx&(1<<16)!=0&&features.edx&(1<<5)!=0;
    let mtrr_supported=features.edx&(1<<12)!=0&&features.edx&(1<<5)!=0;
    let pat_raw=if pat_supported {
        let (lo,hi):(u32,u32);
        asm!("rdmsr",in("ecx")0x277u32,out("eax")lo,out("edx")hi,options(nomem,nostack,preserves_flags));
        ((hi as u64)<<32)|lo as u64
    }else{0};
    let pat=if pat_supported{Some(fbmap::Pat::decode(pat_raw).unwrap_or_else(|e|fbmap_error(e)))}else{None};
    let cd=cr0&(1<<30)!=0;
    let nw=cr0&(1<<29)!=0;
    let snapshot;
    let mtrr_baseline;
    let fb_blocked;
    if let Some(s)=info.framebuffer {
        let (base,used,aperture)=s.aperture();
        let fb=fbmap::Span::new(base,used,aperture,format.bits(),depth).unwrap_or_else(|e|fbmap_error(e));
        log(Info,"fbmap",format_args!("span base={:#x} used_end={:#x} aperture_end={:#x} page_start={:#x} page_end={:#x} pages={} used_bytes={} aperture_bytes={} tail_padding={}",
            base,fb.used_end,fb.aperture_end,fb.page_start,fb.page_end,fb.pages(),used,aperture,fb.page_end-fb.used_end));
        fb.check_image(extent.base(),extent.page_end()).unwrap_or_else(|e|fbmap_error(e));
        let injected=cfg!(feature="test-fbmap-overlap").then_some((fb.page_end-4096,fb.page_end));
        fb.check_free(memory.plan.regions().iter().map(|r|(r.start,r.end)).chain(injected)).unwrap_or_else(|e|fbmap_error(e));
        fb.check_tables(hierarchy.frames().iter().map(|f|f.base)).unwrap_or_else(|e|fbmap_error(e));
        let owner=fb.classify(info.map,info.stride).unwrap_or_else(|e|fbmap_error(e));
        log(Info,"fbmap",format_args!("ownership=ok mmio={} reserved={} unlisted={} cache_caps={:#x} image_disjoint=true pmm_excluded=true inherited_disjoint=true trusted_gop=true",
            owner.mmio,owner.reserved,owner.unlisted,owner.cache_caps));
        log(Info,"fbmap",format_args!("cache cpuid_edx={:#010x} pat_supported={} pat_raw={:#018x} mtrr_supported={} cd={} nw={} effective=unresolved",
            features.edx,pat_supported,pat_raw,mtrr_supported,cr0&(1<<30)!=0,cr0&(1<<29)!=0));
        let cov=fb.inspect(pat,|va|{
            let d=paging::translate_detail(cr3,five,va,read_entry)?;
            let m=d.mapping;
            let readable=(!m.user||!controls.smap||controls.ac)&&!controls.pke&&!controls.pks&&(!m.nx||controls.nxe);
            Some(fbmap::Page{physical:if cfg!(feature="test-fbmap-alias")&&va==fb.page_end-4096 {va-4096}else{m.physical},
                size:m.size,readable,writable:readable&&(m.writable||!controls.wp),selector:d.selector})
        }).unwrap_or_else(|e|fbmap_error(e));
        let fb_cr3:u64;
        asm!("mov {}, cr3",out(reg)fb_cr3,options(nomem,nostack,preserves_flags));
        if fb_cr3!=cr3{fbmap_error(fbmap::Error::ActiveRootChanged);}
        let q=cov.selectors;
        log(Info,"fbmap",format_args!("coverage=ok pages={} leaf4k={} leaf2m={} leaf1g={} selectors={},{},{},{},{},{},{},{} pat_types={:#04x} identity=true supervisor_rw=true target=rw-nx-supervisor cache_pending=true cr3_before={:#x} cr3_after={:#x} applied=false",
            fb.pages(),cov.leaf4k,cov.leaf2m,cov.leaf1g,q[0],q[1],q[2],q[3],q[4],q[5],q[6],q[7],cov.pat_types,cr3,fb_cr3));
        // Inventory MTRRs on the BSP; no write, cache flush or address-space
        // change. Preserve the inherited PAT selector when evaluating a
        // candidate. Actual transition, alias and AP checks remain separate.
        let mut tally=mtrr::Tally::default();
        (snapshot,mtrr_baseline)=capture_mtrr(format.bits(),mtrr_supported);
        if let Some(snap)=snapshot.as_ref(){
            // Sweep full inherited leaves (including portions outside the
            // used framebuffer) before classifying each intersecting page.
            let mut va=fb.page_start;
            let mut cache_selectors=[0u64;8];
            while va<fb.page_end{
                let d=paging::translate_detail(cr3,five,va,read_entry).unwrap_or_else(||fbmap_error(fbmap::Error::Missing(va)));
                let m=d.mapping;
                if m.physical!=va||!matches!(m.size,4096|0x20_0000|0x4000_0000)||d.selector>=8{
                    mtrr_error(mtrr::Error::Range);
                }
                let start=va&!(m.size-1);
                let end=start.checked_add(m.size).unwrap_or_else(||mtrr_error(mtrr::Error::Range));
                let next=fb.page_end.min(end);
                let pages=(next-va)/4096;
                let typ=snap.uniform(start,end).unwrap_or_else(|e|mtrr_error(e));
                let pt=pat.map(|p|p.types[d.selector as usize]);
                let effective=mtrr::effective(typ,pt,cd,nw);
                tally.observe(d.selector,pages,effective);
                cache_selectors[d.selector as usize]+=pages;
                log(Info,"mtrr",format_args!("leaf start={:#x} end={:#x} size={} used_pages={} selector={} mtrr_type={} pat_type={} effective_type={}",
                    start,end,m.size,pages,d.selector,typ.code(),pt.unwrap_or(255),effective.unwrap_or(255)));
                va=next;
            }
            if cache_selectors!=cov.selectors||tally.counts.iter().sum::<u64>()+tally.unresolved!=fb.pages(){
                mtrr_error(mtrr::Error::Range);
            }
        }else{
            // No MTRR capability: do not touch architectural MTRR MSRs.
            tally.unresolved=fb.pages();
        }
        let (candidate_selector,candidate_type)=tally.candidate().unwrap_or((255,255));
        let cache_cr3:u64;
        asm!("mov {}, cr3",out(reg)cache_cr3,options(nomem,nostack,preserves_flags));
        if cache_cr3!=cr3{fbmap_error(fbmap::Error::ActiveRootChanged);}
        log(Info,"mtrr",format_args!("framebuffer=checked pages={} leaves={} uc={} wc={} wt={} wp={} wb={} unresolved={} candidate_selector={} candidate_type={} model=architectural-subset bsp_only=true cr3_before={:#x} cr3_after={:#x} applied=false",
            fb.pages(),tally.leaves,tally.counts[0],tally.counts[1],tally.counts[4],tally.counts[5],tally.counts[6],tally.unresolved,
            candidate_selector,candidate_type,cr3,cache_cr3));
        // Produce and re-decode all detached 4 KiB device words. A policy
        // candidate from the prior stage is necessary, never sufficient to
        // install a mapping. The old leaf selector must agree on every page.
        if let Some((selector,kind))=tally.candidate(){
            if !matches!(kind,0|1)||!pat_supported||selector>=8||
                cov.selectors[selector as usize]!=fb.pages(){
                device_pte_error(pte::Error::DevicePolicy(fb.page_start));
            }
            let mut digest=pte::Digest::new();
            let mut count=0u64;
            let mut first=0u64;
            let mut last=0u64;
            for va in (fb.page_start..fb.page_end).step_by(4096){
                let d=paging::translate_detail(cr3,five,va,read_entry)
                    .unwrap_or_else(||device_pte_error(pte::Error::DevicePolicy(va)));
                if d.mapping.physical!=va||d.selector!=selector{
                    device_pte_error(pte::Error::DevicePolicy(va));
                }
                let candidate=format.encode_device(va,selector,pat_supported)
                    .unwrap_or_else(|e|device_pte_error(e));
                // Test-only corruption of the last detached word. Neither
                // the active nor the inactive hierarchy is mutated.
                let word=if va==fb.page_end-4096&&cfg!(feature="test-device-flags"){
                    candidate|4
                }else if va==fb.page_end-4096&&cfg!(feature="test-device-cache"){
                    candidate^8
                }else{candidate};
                if word!=candidate{
                    log(Info,"device-pte",format_args!("inject va={:#x} original={:#018x} word={:#018x}",va,candidate,word));
                }
                format.verify_device(word,va,selector,pat_supported)
                    .unwrap_or_else(|e|device_pte_error(e));
                if count==0{first=word;}
                last=word;
                count+=1;
                digest.observe(va,word);
            }
            if count!=fb.pages(){device_pte_error(pte::Error::DevicePolicy(fb.page_start));}
            let device_cr3:u64;
            asm!("mov {}, cr3",out(reg)device_cr3,options(nomem,nostack,preserves_flags));
            if device_cr3!=cr3{fbmap_error(fbmap::Error::ActiveRootChanged);}
            log(Info,"device-pte",format_args!("encode=ok start={:#x} end={:#x} pages={} selector={} effective_type={} first={:#018x} last={:#018x} digest={:#018x} supervisor_rw_nx=true detached=true cr3_before={:#x} cr3_after={:#x} applied=false",
                fb.page_start,fb.page_end,count,selector,kind,first,last,digest.value(),cr3,device_cr3));
            let plan=pte::DevicePlan::new(format,depth,fb.page_start,fb.page_end,selector,kind,pat_supported)
                .unwrap_or_else(|e|device_pte_error(e));
            let added=fresh.append_device(plan,pat_supported).unwrap_or_else(|e|fresh_error(e));
            let combined=fresh.summary().unwrap_or_else(|e|fresh_error(e));
            let mut written_digest=pte::Digest::new();
            for va in (plan.start()..plan.end()).step_by(4096){
                let word=fresh.device_word(va,pat_supported).unwrap_or_else(|e|fresh_error(e));
                written_digest.observe(va,word);
            }
            if combined.frames!=stats.frames+added||combined.links+1!=combined.frames||
                combined.leaves!=stats.leaves+count as usize||combined.devices as u64!=count||
                written_digest.value()!=digest.value(){
                fresh_error(fresh::Error::Counts);
            }
            log(Info,"device-tree",format_args!("readback=ok root={:#x} levels={} tables={} added_tables={} links={} leaves={} image_pages={} device_pages={} unused={} l1={} l2={} l3={} l4={} l5={} selector={} effective_type={} device_digest={:#018x} arena_digest={:#018x} active=false",
                candidate_root,depth,combined.frames,added,combined.links,combined.leaves,stats.leaves,combined.devices,combined.unused,
                combined.levels[0],combined.levels[1],combined.levels[2],combined.levels[3],combined.levels[4],plan.selector(),plan.kind(),written_digest.value(),combined.digest));
            #[cfg(any(feature="test-combined-cache",feature="test-combined-missing"))]
            {
                let va=plan.end()-4096;
                let (old,word)=fresh.inject_device(va,cfg!(feature="test-combined-missing")).unwrap_or_else(|e|fresh_error(e));
                log(Info,"device-tree",format_args!("inject va={:#x} original={:#018x} word={:#018x}",va,old,word));
            }
            let final_audit=audit::inspect_with_device(fresh.backing(),arena_span,candidate_root,format,depth,protection.ranges(),Some(plan),pat_supported)
                .unwrap_or_else(|e|audit_error(e));
            if final_audit.frames!=combined.frames||final_audit.links!=combined.links||
                final_audit.leaves!=combined.leaves as u64||final_audit.unused!=combined.unused||
                final_audit.levels!=combined.levels||final_audit.rx!=audited.rx||final_audit.ro!=audited.ro||
                final_audit.rw!=audited.rw||final_audit.absent!=audited.absent||
                final_audit.devices!=count||final_audit.device_digest!=written_digest.value()||
                final_audit.arena_digest!=combined.digest{
                audit_error(audit::Error::Counts);
            }
            let after:u64;
            asm!("mov {}, cr3", out(reg) after,options(nomem,nostack,preserves_flags));
            if after!=cr3{audit_error(audit::Error::ActiveRootChanged);}
            audited_digest=final_audit.arena_digest;
            log(Info,"device-tree",format_args!("audit=ok root={:#x} tables={} links={} leaves={} rx={} ro={} rw={} device_pages={} absent={} zero_slots={} present_digest={:#018x} device_digest={:#018x} arena_digest={:#018x} cr3_before={:#x} cr3_after={:#x} exact=true active=false",
                candidate_root,final_audit.frames,final_audit.links,final_audit.leaves,final_audit.rx,final_audit.ro,final_audit.rw,final_audit.devices,final_audit.absent,final_audit.zero_slots,
                final_audit.present_digest,final_audit.device_digest,final_audit.arena_digest,cr3,after));
        }else{
            log(Info,"device-pte",format_args!("skipped=no-cache-candidate applied=false"));
            log(Info,"device-tree",format_args!("skipped=no-cache-candidate active=false"));
        }
        // A unique physical-table census cannot identify aliases produced
        // by shared incoming links. Revisit every bounded virtual path and
        // classify ONLY leaves whose physical interval overlaps the device.
        // Never read framebuffer contents or activate the detached CR3.
        let candidate=tally.candidate();
        let mut identity_selectors=[0u64;8];
        let alias_stats=alias::inspect(root,depth,format.bits(),fb.page_start,fb.page_end,candidate,
            alias::SLOT_BUDGET,|frame,level|hierarchy.level(frame)==Some(level),
            |addr,va,level|{
                let word=core::ptr::read_volatile(addr as *const u64);
                // CI-only alternate read view: mirror the first root link
                // into the empty final root slot. This exercises a shared
                // subtree under an upper-canonical VA. No PTE is modified.
                if cfg!(feature="test-cache-alias")&&addr==root+4088&&level==depth{
                    let original=core::ptr::read_volatile(root as *const u64);
                    assert_eq!(word&1,0);
                    assert_eq!(original&129,1);
                    log(Info,"alias",format_args!("inject root_slot={} original={:#018x} word={:#018x}",511,word,original));
                    return Some(original);
                }
                // Toggle PWT in the mirrored leaf that covers the last
                // framebuffer page, not the actual identity-path leaf.
                if cfg!(feature="test-cache-alias")&&va>>63!=0&&word&1!=0&&
                    (level==1||(level<=3&&word&128!=0)){
                    let size=1u64<<(12+9*(level-1));
                    let pa=(word&0x000f_ffff_ffff_f000)&!(size-1);
                    if pa<=fb.page_end-4096&&fb.page_end-4096-pa<size{
                        log(Info,"alias",format_args!("inject leaf_va={:#x} original={:#018x} word={:#018x}",va,word,word^8));
                        return Some(word^8);
                    }
                }
                Some(word)
            },|r|{
                let mt=snapshot.as_ref().map(|snap|snap.uniform(r.pa,r.pa+r.size).unwrap_or_else(|e|mtrr_error(e)))
                    .unwrap_or(mtrr::Uniform::Undefined);
                let pt=pat.map(|p|p.types[r.selector as usize]);
                let effective=mtrr::effective(mt,pt,cd,nw);
                if r.identity(){identity_selectors[r.selector as usize]+=r.pages();}
                log(Info,"alias",format_args!("overlap va={:#x} pa={:#x} size={} start={:#x} end={:#x} pages={} selector={} mtrr_type={} pat_type={} effective_type={} identity={}",
                    r.va,r.pa,r.size,r.start,r.end,r.pages(),r.selector,mt.code(),pt.unwrap_or(255),effective.unwrap_or(255),r.identity()));
                effective
            }).unwrap_or_else(|e|alias_error(e));
        if identity_selectors!=cov.selectors||(mtrr_supported&&alias_stats.identity_leaves!=tally.leaves){
            alias_error(alias::Error::Identity{expected:fb.pages(),actual:alias_stats.identity_pages});
        }
        // In the non-shared case the path walk must match the earlier
        // unique-frame census exactly. An injected mirror is deliberately
        // absent from that earlier, real inventory.
        if !cfg!(feature="test-cache-alias")&&hs.shared==0&&
            (alias_stats.paths!=full_count as u64||alias_stats.slots!=hs.slots||
            alias_stats.absent!=hs.absent||alias_stats.links!=hs.links||alias_stats.leaf4k!=hs.leaf4k||
            alias_stats.leaf2m!=hs.leaf2m||alias_stats.leaf1g!=hs.leaf1g){
            alias_error(alias::Error::Budget);
        }
        let after:u64;
        asm!("mov {}, cr3",out(reg)after,options(nomem,nostack,preserves_flags));
        if after!=cr3{alias_error(alias::Error::ActiveRootChanged);}
        fb_blocked=alias_stats.blocked(candidate);
        log(Info,"alias",format_args!("scan=ok paths={} slots={} absent={} links={} leaf4k={} leaf2m={} leaf1g={} identity_leaves={} alias_leaves={} identity_pages={} alias_pages={} selector_conflict={} effective_conflict={} unresolved={} candidate_selector={} candidate_type={} blocked={} cr3_before={:#x} cr3_after={:#x} active=false",
            alias_stats.paths,alias_stats.slots,alias_stats.absent,alias_stats.links,alias_stats.leaf4k,alias_stats.leaf2m,alias_stats.leaf1g,
            alias_stats.identity_leaves,alias_stats.alias_leaves,alias_stats.identity_pages,alias_stats.alias_pages,
            alias_stats.selector_conflict,alias_stats.effective_conflict,alias_stats.unresolved,candidate_selector,candidate_type,
            fb_blocked,cr3,after));
    }else{
        log(Info,"fbmap",format_args!("absent=true applied=false"));
        log(Info,"device-tree",format_args!("skipped=no-framebuffer active=false"));
        log(Info,"alias",format_args!("skipped=no-framebuffer blocked=true active=false"));
        (snapshot,mtrr_baseline)=capture_mtrr(format.bits(),mtrr_supported);
        fb_blocked=true;
    }
    // Ordinary RAM must remain WB under both the inherited mapping and
    // actual detached 4 KiB image leaves. Inspect the complete PE extent,
    // including gaps and every used/unused page-table arena frame.
    let uniform=|start,end|snapshot.as_ref().map(|snap|snap.uniform(start,end)
        .unwrap_or_else(|e|mtrr_error(e))).unwrap_or(mtrr::Uniform::Undefined);
    let resolve=|mt,selector:u8|mtrr::effective(mt,pat.map(|p|p.types[selector as usize]),cd,nw);
    let walk_controls_ok=!cd&&!nw&&candidate_root==arena_span.base()&&candidate_root%4096==0;
    log(Info,"ram-cache",format_args!("controls pat_supported={} pat0={} cd={} nw={} root={:#x} root_pwt_pcd=0 link_pwt_pcd=0 walk_controls_ok={} bsp_only=true",
        pat_supported,pat.map_or(255,|p|p.types[0]),cd,nw,candidate_root,walk_controls_ok));
    let ram=ramcache::inspect(header,extent.page_end(),arena_span.base(),arena_span.end(),walk_controls_ok,|va|{
        let old=paging::translate_detail(cr3,five,va,read_entry)?;
        let base=old.mapping.physical&!(old.mapping.size-1);
        let end=base.checked_add(old.mapping.size)?;
        let old_type=resolve(uniform(base,end),old.selector);
        let page_type=uniform(va,va+4096);
        let policy=protection.ranges().iter().find(|r|r.start<=va&&va<r.end)?.policy;
        let actual=fresh.lookup(va).unwrap_or_else(|e|fresh_error(e));
        if let Some(leaf)=actual{
            if leaf.physical!=va||leaf.permissions!=policy.leaf_permissions(){ramcache_error(ramcache::Error::Target(va));}
        }
        let selector=actual.map_or(0,|l|(((l.permissions>>3)&3)|((l.permissions>>5)&4)) as u8);
        Some(ramcache::Page{physical:old.mapping.physical,inherited_selector:old.selector,inherited_type:old_type,
            planned_present:policy!=protect::Policy::Unmapped,actual_present:actual.is_some(),actual_selector:selector,
            target_type:resolve(page_type,selector),mtrr_type:if let mtrr::Uniform::Type(t)=page_type{Some(t)}else{None}})
    }).unwrap_or_else(|e|ramcache_error(e));
    if ram.pages!=planned.pages||ram.present!=actual_present||ram.absent!=actual_absent||ram.arena_pages!=arena::CAPACITY as u64{
        ramcache_error(ramcache::Error::Counts);
    }
    // Reconstruct every virtual path to the physical image range. Separate
    // alias accounting for the arena is a subset, never double-counted.
    let mut arena_alias_pages=0u64;
    let mut identity_types=[0u64;3];
    let mut identity_conflicts=0u64;
    let aliases=alias::inspect(root,depth,format.bits(),header,extent.page_end(),Some((0,6)),
        alias::SLOT_BUDGET,|frame,level|hierarchy.level(frame)==Some(level),
        |addr,va,level|{
            let word=core::ptr::read_volatile(addr as *const u64);
            // Isolated CI alternate view of the real inherited root. No
            // PTE write: mirror the first subtree and change one alias.
            if cfg!(feature="test-ram-cache-alias")&&addr==root+4088&&level==depth{
                let original=core::ptr::read_volatile(root as *const u64);
                assert_eq!(word&1,0);assert_eq!(original&129,1);
                log(Info,"ram-cache",format_args!("inject root_slot=511 original={:#018x} word={:#018x}",word,original));
                return Some(original);
            }
            if cfg!(feature="test-ram-cache-alias")&&va>>63!=0&&word&1!=0&&
                (level==1||(level<=3&&word&128!=0)){
                let size=1u64<<(12+9*(level-1));
                let pa=(word&0x000f_ffff_ffff_f000)&!(size-1);
                if pa<=arena_span.end()-4096&&arena_span.end()-4096-pa<size{
                    log(Info,"ram-cache",format_args!("inject leaf_va={:#x} original={:#018x} word={:#018x}",va,word,word^8));
                    return Some(word^8);
                }
            }
            Some(word)
        },|r|{
            let mt=uniform(r.pa,r.pa+r.size);
            let effective=resolve(mt,r.selector);
            if r.identity(){
                identity_types[match effective{Some(6)=>0,Some(_)=>1,None=>2}]+=r.pages();
                if r.selector!=0{identity_conflicts+=r.pages();}
            }else{
                let lo=r.start.max(arena_span.base());let hi=r.end.min(arena_span.end());
                if lo<hi{arena_alias_pages+=(hi-lo)/4096;}
            }
            log(Info,"ram-cache",format_args!("overlap va={:#x} pa={:#x} size={} start={:#x} end={:#x} pages={} selector={} mtrr_type={} pat_type={} effective_type={} identity={}",
                r.va,r.pa,r.size,r.start,r.end,r.pages(),r.selector,mt.code(),pat.map_or(255,|p|p.types[r.selector as usize]),effective.unwrap_or(255),r.identity()));
            effective
        }).unwrap_or_else(|e|alias_error(e));
    if aliases.identity_pages!=ram.pages||identity_types!=[ram.inherited_wb,ram.inherited_other,ram.inherited_unknown]||
        identity_conflicts!=ram.selector_conflicts||arena_alias_pages>aliases.alias_pages{
        ramcache_error(ramcache::Error::Counts);
    }
    if !cfg!(feature="test-ram-cache-alias")&&hs.shared==0&&
        (aliases.paths!=full_count as u64||aliases.slots!=hs.slots||aliases.absent!=hs.absent||aliases.links!=hs.links||
        aliases.leaf4k!=hs.leaf4k||aliases.leaf2m!=hs.leaf2m||aliases.leaf1g!=hs.leaf1g){
        ramcache_error(ramcache::Error::Counts);
    }
    let ram_after:u64;
    asm!("mov {}, cr3",out(reg)ram_after,options(nomem,nostack,preserves_flags));
    if ram_after!=cr3{ramcache_error(ramcache::Error::ActiveRootChanged);}
    let ram_blocked=ram.blocked()||aliases.blocked(Some((0,6)));
    log(Info,"ram-cache",format_args!("scan=ok paths={} slots={} absent={} links={} leaf4k={} leaf2m={} leaf1g={} identity_leaves={} alias_leaves={} identity_pages={} alias_pages={} arena_alias_pages={} selector_conflict={} effective_conflict={} unresolved={} active=false",
        aliases.paths,aliases.slots,aliases.absent,aliases.links,aliases.leaf4k,aliases.leaf2m,aliases.leaf1g,aliases.identity_leaves,aliases.alias_leaves,aliases.identity_pages,aliases.alias_pages,arena_alias_pages,aliases.selector_conflict,aliases.effective_conflict,aliases.unresolved));
    log(Info,"ram-cache",format_args!("preflight=checked image_pages={} present={} gaps={} inherited_wb={} inherited_other={} inherited_unknown={} identity_selector_conflict={} target_wb={} target_other={} target_unknown={} arena_pages={} arena_wb={} walk_wb={} ram_blocked={} framebuffer_blocked={} cache_blocked={} cr3_before={:#x} cr3_after={:#x} active=false",
        ram.pages,ram.present,ram.absent,ram.inherited_wb,ram.inherited_other,ram.inherited_unknown,ram.selector_conflicts,ram.target_wb,ram.target_other,ram.target_unknown,
        ram.arena_pages,ram.arena_wb,ram.walk_wb,ram_blocked,fb_blocked,ram_blocked||fb_blocked,cr3,ram_after));
    // Architectural state and complete unique-table census. No write to
    // CR0/CR3/CR4, EFER, TLB or inherited PTEs is performed by this stage.
    let actual=transition_state();
    let max_basic=core::arch::x86_64::__cpuid(0).eax;
    let (ebx7,ecx7)=if max_basic>=7{
        let r=core::arch::x86_64::__cpuid_count(7,0);(r.ebx,r.ecx)
    }else{(0,0)};
    let caps=transition::Caps{edx:features.edx,ecx:features.ecx,ebx7,ecx7,ext_edx:nx_edx,width:format.bits()};
    log(Info,"transition",format_args!("caps max_basic={:#x} edx1={:#x} ecx1={:#x} ebx7={:#x} ecx7={:#x} ext_edx={:#x} width={} invpcid={}",
        max_basic,caps.edx,caps.ecx,caps.ebx7,caps.ecx7,caps.ext_edx,caps.width,caps.ebx7&(1<<10)!=0));
    if (actual.cr0,actual.cr3,actual.cr4,actual.efer,actual.cs)!=(cr0,cr3,cr4,efer,cs){transition_error(transition::Error::Changed);}
    let mut view=actual;
    if cfg!(feature="test-transition-pge"){view.cr4|=1<<7;}
    if cfg!(feature="test-transition-pcid"){view.cr4|=1<<17;}
    log(Info,"transition",format_args!("state cr0={:#x} cr3={:#x} cr4={:#x} efer={:#x} flags={:#x} cs={:#x} view_cr4={:#x} depth={} target={:#x}",
        actual.cr0,actual.cr3,actual.cr4,actual.efer,actual.flags,actual.cs,view.cr4,depth,candidate_root));
    let mut injected=false;
    let gs=transition::census(format.bits(),depth,hierarchy.frames().iter().map(|f|(f.base,f.level)),
        |base,level|hierarchy.level(base)==Some(level),
        |addr,level|{
            let w=core::ptr::read_volatile(addr as *const u64);
            if cfg!(feature="test-transition-pge")&&!injected&&w&1!=0&&
                (level==1||(level<=3&&w&128!=0)){
                let size=1u64<<(12+9*(level-1));
                let pa=(w&format.address_mask())&!(size-1);
                if header>=pa&&header-pa<size{
                    injected=true;
                    log(Info,"transition",format_args!("inject slot={:#x} level={} original={:#x} word={:#x}",addr,level,w,w|256));
                    return Some(w|256);
                }
            }
            Some(w)
        },|base,level,t|{
            log(Info,"transition",format_args!("table base={:#x} level={} absent={} links={} leaf4k={} leaf2m={} leaf1g={} global4k={} global2m={} global1g={} ignored_link_g={}",
                base,level,t.absent,t.links,t.leaf4k,t.leaf2m,t.leaf1g,t.g4k,t.g2m,t.g1g,t.ignored_link_g));
        }).unwrap_or_else(|e|transition_error(e));
    if (gs.tables,gs.slots,gs.absent,gs.links,gs.leaf4k,gs.leaf2m,gs.leaf1g)!=
       (full_count as u64,hs.slots,hs.absent,hs.links,hs.leaf4k,hs.leaf2m,hs.leaf1g)||
       (cfg!(feature="test-transition-pge")&&!injected){transition_error(transition::Error::Counts);}
    let mut candidate_globals=0;
    for frame in 0..arena::CAPACITY{for slot in 0..512{
        if fresh.backing().read_word(frame,slot)&256!=0{candidate_globals+=1;}
    }}
    log(Info,"transition",format_args!("globals tables={} slots={} absent={} links={} leaf4k={} leaf2m={} leaf1g={} global4k={} global2m={} global1g={} ignored_link_g={} global_pages={} candidate_globals={}",
        gs.tables,gs.slots,gs.absent,gs.links,gs.leaf4k,gs.leaf2m,gs.leaf1g,gs.g4k,gs.g2m,gs.g1g,gs.ignored_link_g,gs.global_pages(),candidate_globals));
    let plan=transition::plan(caps,view,depth,candidate_root,ram_blocked||fb_blocked,candidate_globals);
    log(Info,"transition",format_args!("plan blockers={:#x} steps={} pge={} pcide={} pcid_tag={} wp={} nxe={} cache_blocked={} bsp_only=true planned_only=true active=false",
        plan.blockers,plan.actions().len(),view.cr4&(1<<7)!=0,view.cr4&(1<<17)!=0,
        if view.cr4&(1<<17)!=0{view.cr3&0xfff}else{0},view.cr0&(1<<16)!=0,view.efer&(1<<11)!=0,ram_blocked||fb_blocked));
    for (i,step) in plan.actions().iter().enumerate(){let (op,value)=step.data();
        log(Info,"transition",format_args!("step index={} op={} value={:#x}",i,op,value));}
    let after=transition_state();
    if !actual.same_controls(after){transition_error(transition::Error::Changed);}
    log(Info,"transition",format_args!("unchanged cr0={:#x} cr3={:#x} cr4={:#x} efer={:#x} flags={:#x} cs={:#x} control_mask={:#x} active=false",
        after.cr0,after.cr3,after.cr4,after.efer,after.flags,after.cs,transition::CONTROL_FLAGS));
    // Late independent read of all 64 stack paths in the actual final
    // detached root. The full raw census has already rejected aliases.
    #[cfg(feature="test-guard-remap")]
    {
        fresh.map_identity(guard.base(),protect::Policy::ReadWrite.leaf_permissions()).unwrap_or_else(|e|fresh_error(e));
        let leaf=fresh.lookup(guard.base()).unwrap().unwrap();
        log(Info,"guard",format_args!("inject va={:#x} original=0x0 word={:#x}",guard.base(),leaf.physical|leaf.permissions));
    }
    #[cfg(feature="test-guard-neighbor")]
    {
        let old=fresh.inject_guard_remove(guard.end()).unwrap_or_else(|e|fresh_error(e));
        log(Info,"guard",format_args!("inject va={:#x} original={:#x} word=0x0",guard.end(),old));
    }
    let guard_walk=guard::Walk{root:candidate_root,arena_start:arena_span.base(),arena_end:arena_span.end(),width:format.bits(),depth};
    let checked_guard_pages=guard_walk.verify(guard,|frame,slot|Some(fresh.backing().read_word(frame,slot)),
        |va,p|log(Info,"guard",format_args!("raw va={:#x} level={} slot={:#x} word={:#018x}",va,p.level,p.slot,p.word)))
        .unwrap_or_else(|e|guard_error(e));
    let guard_cr3:u64;
    asm!("mov {}, cr3",out(reg)guard_cr3,options(nomem,nostack,preserves_flags));
    if guard_cr3!=cr3{guard_error(guard::Error::Changed);}
    stack::check_guard().unwrap_or_else(|_|guard_error(guard::Error::Inherited));
    log(Info,"guard",format_args!("audit=ok absent=1 usable={} raw=true canary=ok cr3_before={:#x} cr3_after={:#x} active=false",
        checked_guard_pages,cr3,guard_cr3));
    #[cfg(feature="test-recovery-stack-guard")]
    {
        fresh.map_identity(recovery_guard.base(),protect::Policy::ReadWrite.leaf_permissions()).unwrap_or_else(|e|fresh_error(e));
        let leaf=fresh.lookup(recovery_guard.base()).unwrap().unwrap();
        log(Info,"recovery-stack",format_args!("inject mapping va={:#x} original=0x0 word={:#x}",recovery_guard.base(),leaf.physical|leaf.permissions));
    }
    #[cfg(feature="test-recovery-stack-top")]
    {
        let va=recovery_guard.top()-4096;
        let old=fresh.inject_guard_remove(va).unwrap_or_else(|e|fresh_error(e));
        log(Info,"recovery-stack",format_args!("inject mapping va={:#x} original={:#x} word=0x0",va,old));
    }
    let rs_pages=guard_walk.verify(recovery_guard,|frame,slot|Some(fresh.backing().read_word(frame,slot)),
        |va,p|log(Info,"recovery-stack",format_args!("raw va={:#x} level={} slot={:#x} word={:#018x}",va,p.level,p.slot,p.word)))
        .unwrap_or_else(|e|recovery_stack_error(match e{guard::Error::GuardWord(v)=>recovery_stack::Error::GuardMapping(v),
            guard::Error::Usable(v)=>recovery_stack::Error::UsableMapping(v),_=>recovery_stack::Error::Mapping}));
    recovery_stack::Storage::verify(recovery_stack_ptr).unwrap_or_else(|e|recovery_stack_error(e));
    if !actual.same_controls(transition_state()){recovery_stack_error(recovery_stack::Error::Changed);}
    log(Info,"recovery-stack",format_args!("audit=ok absent=1 usable={} raw=true canary=ok active=false",rs_pages));
    activation_audits|=activation::GUARD;
    // Audit execution continuity using live descriptor registers and the
    // detached root. Do not execute the proposed transition or touch CR3.
    let (live_ip,live_sp):(u64,u64);
    asm!("lea {ip}, [rip + 2f]","mov {sp}, rsp","2:",ip=out(reg)live_ip,sp=out(reg)live_sp,
        options(nomem,nostack,preserves_flags));
    let live_regs=continuity_registers();
    let resource=|kind|layout.ranges().iter().find(|r|r.kind==kind).copied().unwrap();
    let gdt_r=resource(Kind::Gdt);
    let idt_r=resource(Kind::Idt);
    let tss_r=resource(Kind::Tss);
    let emergency_r=resource(Kind::Emergency);
    live_regs.validate(gdt_r.start,idt_r.start).unwrap_or_else(|e|continuity_error(e));
    if (live_regs.gdt,live_regs.idt,live_regs.tr,live_regs.cs,live_regs.ss)!=(gdt_base,idt_base,tr,cs,ss){
        continuity_error(continuity::Error::DescriptorRegisters);
    }
    let headroom=continuity::stack(bounds.base,bounds.top,live_sp,stack::GUARD_BYTES).unwrap_or_else(|e|continuity_error(e));
    stack::check_guard().unwrap_or_else(|_|continuity_error(continuity::Error::Stack));
    log(Info,"continuity",format_args!("live rip={:#x} rsp={:#x} stack_base={:#x} stack_top={:#x} headroom={} guard=canary-inherited-detached-absent gdtr={:#x} gdt_limit={} idtr={:#x} idt_limit={} tr={:#x} cs={:#x} ss={:#x}",
        live_ip,live_sp,bounds.base,bounds.top,headroom,live_regs.gdt,live_regs.gdtr_limit,live_regs.idt,live_regs.idtr_limit,live_regs.tr,live_regs.cs,live_regs.ss));
    let lookup=|va:u64|{
        let old=paging::translate_flags(cr3,five,va,|addr|{
            if !hierarchy.contains(addr&!4095){return None;}
            read_entry(addr)
        })?;
        let leaf=fresh.lookup(va).ok()??;
        if cfg!(feature="test-continuity-page")&&va==bounds.top-4096{
            log(Info,"continuity",format_args!("inject page={:#x} original={:#x} word={:#x}",va,leaf.physical|leaf.permissions,0));
            return None;
        }
        let sr=!old.user||!controls.smap||controls.ac;
        Some(continuity::Page{physical:old.physical,read:sr,write:sr&&(old.writable||!controls.wp),
            execute:!old.nx&&(!old.user||!controls.smep),target_physical:leaf.physical,target_flags:leaf.permissions})
    };
    let mut claims=0u64;
    let mut count=0u64;
    let mut check=|name:&str,start:u64,bytes:u64,role:continuity::Role|{
        let n=continuity::range(start,bytes,role,lookup).unwrap_or_else(|e|continuity_error(e));
        log(Info,"continuity",format_args!("range name={} start={:#x} end={:#x} pages={} role={} old=ok target=ok",name,start,start+bytes,n,role.label()));
        claims+=n;count+=1;
    };
    for r in layout.ranges(){
        if r.kind==Kind::Stack{check("stack",guard.end(),r.end-guard.end(),continuity::Role::Rw);}
        else if r.kind==Kind::RecoveryStack{check("recovery_stack",recovery_guard.end(),r.end-recovery_guard.end(),continuity::Role::Rw);}
        else{check(r.kind.label(),r.start,r.bytes(),continuity::Role::Rw);}
    }
    check("rip",live_ip,15,continuity::Role::Rx);
    let [vectors,common,exception,report]=fault::continuity_symbols();
    check("vector_table",vectors,2048,continuity::Role::Ro);
    for (name,addr) in [("common",common),("exception",exception),("report",report)]{
        check(name,addr,15,continuity::Role::Rx);
    }
    // Raw byte copies only from the verified retained descriptor regions.
    let read_u64=|addr:u64|{let mut b=[0u8;8];for (i,v) in b.iter_mut().enumerate(){*v=core::ptr::read_volatile((addr+i as u64)as *const u8);}u64::from_le_bytes(b)};
    let mut gdt_words=[0u64;5];
    for (i,w) in gdt_words.iter_mut().enumerate(){*w=read_u64(gdt_r.start+i as u64*8);}
    continuity::gdt(gdt_words,tss_r.start).unwrap_or_else(|e|continuity_error(e));
    log(Info,"continuity",format_args!("gdt words={:#018x},{:#018x},{:#018x},{:#018x},{:#018x} busy_tss={:#x}",gdt_words[0],gdt_words[1],gdt_words[2],gdt_words[3],gdt_words[4],tss_r.start));
    let mut tss_copy=[0u8;104];
    for (i,v) in tss_copy.iter_mut().enumerate(){*v=core::ptr::read_volatile((tss_r.start+i as u64)as *const u8);}
    for (i,w) in tss_copy.chunks_exact(8).enumerate(){
        log(Info,"continuity",format_args!("tss_word offset={} value={:#018x}",i*8,u64::from_le_bytes(w.try_into().unwrap())));
    }
    continuity::tss(&tss_copy,emergency_r.end).unwrap_or_else(|e|continuity_error(e));
    log(Info,"continuity",format_args!("tss base={:#x} bytes=104 ist1={:#x} emergency_base={:#x} iomap=104 rsp_slots=zero other_ist=zero",tss_r.start,emergency_r.end,emergency_r.start));
    let mut gate_pages=0;
    let mut previous=0;
    for index in 0..256u16{
        let addr=idt_r.start+16*u64::from(index);
        let mut lo=read_u64(addr);
        let hi=read_u64(addr+8);
        let expect=read_u64(vectors+8*u64::from(index));
        if cfg!(feature="test-continuity-gate")&&index==255{
            log(Info,"continuity",format_args!("inject gate={} original={:#x} word={:#x}",index,lo,lo^(1<<45)));
            lo^=1<<45;
        }
        let addr=continuity::gate(index,lo,hi,expect).unwrap_or_else(|e|continuity_error(e));
        if addr<=previous{continuity_error(continuity::Error::VectorOrder);}
        previous=addr;
        gate_pages+=continuity::range(addr,15,continuity::Role::Rx,lookup).unwrap_or_else(|e|continuity_error(e));
        log(Info,"continuity",format_args!("gate index={} lo={:#018x} hi={:#018x} target={:#x} vector={:#x} ist={}",index,lo,hi,addr,expect,if index==8{1}else{0}));
    }
    // The detached guard is absent, but the inherited canary is mapped.
    // Recovery remains gated; a dry-run follows, not an actual switch.
    core::mem::drop(check);
    let post_regs=continuity_registers();
    let post_state=transition_state();
    if post_regs!=live_regs||!actual.same_controls(post_state){continuity_error(continuity::Error::Changed);}
    log(Info,"continuity",format_args!("audit=ok ranges={} page_claims={} gates=256 gate_page_claims={} guard_mapped=false guard_canary=ok inherited_root={:#x} detached_root={:#x} cpu_blockers={:#x} recovery=planned-only activation_blocked=true active=false",
        count,claims,gate_pages,cr3,candidate_root,plan.blockers));
    let rs_before=stack::rsp();
    let geometry=recovery_stack::Geometry::new(recovery_guard.base(),recovery_guard.top(),rs_before).unwrap_or_else(|e|recovery_stack_error(e));
    bounds.check_live(rs_before).unwrap_or_else(|_|recovery_stack_error(recovery_stack::Error::Geometry));
    continuity::range(geometry.entry,recovery_stack::FRAME_BYTES,continuity::Role::Rw,lookup)
        .unwrap_or_else(|_|recovery_stack_error(recovery_stack::Error::Mapping));
    let frame_words=recovery_stack::Storage::probe(recovery_stack_ptr,geometry).unwrap_or_else(|e|recovery_stack_error(e));
    let rs_after=stack::rsp();
    if rs_before!=rs_after||!actual.same_controls(transition_state()){recovery_stack_error(recovery_stack::Error::Changed);}
    log(Info,"recovery-stack",format_args!("frame base={:#x} floor={:#x} top={:#x} entry={:#x} bytes=40 headroom={} bsp_before={:#x} bsp_after={:#x} words={:#018x},{:#018x},{:#018x},{:#018x},{:#018x} scrub=ok switched=false",
        geometry.base,geometry.floor,geometry.top,geometry.entry,geometry.entry-geometry.floor,rs_before,rs_after,
        frame_words[0],frame_words[1],frame_words[2],frame_words[3],frame_words[4]));
    #[cfg(feature="test-recovery-stack-canary")]
    {
        let index=recovery_stack::GUARD_WORDS-1;
        let p=recovery_stack_ptr.cast::<u64>().add(index);
        let old=p.read_volatile();
        p.write_volatile(old^1);
        log(Info,"recovery-stack",format_args!("inject canary index={} original={:#x} word={:#x}",index,old,p.read_volatile()));
    }
    recovery_stack::Storage::verify(recovery_stack_ptr).unwrap_or_else(|e|recovery_stack_error(e));
    activation_audits|=activation::CONTINUITY;
    // Recovery metadata lives in the current audited BSP stack frame. It
    // remains valid through this dry-run only (not a durable rollback slot).
    let (start,end)=trampoline::code();
    let context=trampoline::Context{
        controls:[post_state.cr0,post_state.cr3,post_state.cr4,post_state.efer,post_state.flags,u64::from(post_state.cs)],
        width:format.bits(),target:candidate_root,floor:guard.end(),top:bounds.top,start,end,blockers:plan.blockers,
    };
    let mut record=trampoline::Record::new(context).unwrap_or_else(|e|trampoline_error(e));
    let mut observation=trampoline::Observation::default();
    let record_addr=&record as *const _ as u64;
    let obs_addr=&observation as *const _ as u64;
    trampoline::buffers(context,record_addr,obs_addr).unwrap_or_else(|e|trampoline_error(e));
    let check_tramp=|name:&str,a:u64,bytes:u64,role:continuity::Role|{
        let n=continuity::range(a,bytes,role,lookup).unwrap_or_else(|_|trampoline_error(trampoline::Error::Mapping));
        log(Info,"trampoline",format_args!("range name={} start={:#x} end={:#x} pages={} role={} old=ok target=ok",name,a,a+bytes,n,role.label()));
    };
    check_tramp("code",start,end-start,continuity::Role::Rx);
    check_tramp("record",record_addr,trampoline::RECORD_BYTES,continuity::Role::Rw);
    check_tramp("observation",obs_addr,trampoline::OBS_BYTES,continuity::Role::Rw);
    let code_hash=trampoline::hash((start..end).map(|a|core::ptr::read_volatile(a as *const u8)));
    log(Info,"trampoline",format_args!("code start={:#x} end={:#x} bytes={} hash={:#018x} abi=win64",start,end,end-start,code_hash));
    log(Info,"trampoline",format_args!("pre record={:#x} observation={:#x} floor={:#x} top={:#x} lifetime=stack-dry-run",record_addr,obs_addr,context.floor,context.top));
    for (i,w) in record.words.iter().enumerate(){log(Info,"trampoline",format_args!("record index={} word={:#018x}",i,w));}
    if cfg!(feature="test-trampoline-record"){
        let old=record.words[15];record.words[15]^=1;
        log(Info,"trampoline",format_args!("inject record index=15 original={:#x} word={:#x}",old,record.words[15]));
    }
    record.validate(context).unwrap_or_else(|e|trampoline_error(e));
    let result=trampoline::probe(&record,&mut observation);
    for (i,w) in observation.words.iter().enumerate(){log(Info,"trampoline",format_args!("sample index={} word={:#018x}",i,w));}
    if cfg!(feature="test-trampoline-observation"){
        let old=observation.words[1];observation.words[1]^=4096;
        log(Info,"trampoline",format_args!("inject observation index=1 original={:#x} word={:#x}",old,observation.words[1]));
    }
    observation.validate(context,&record,record_addr,obs_addr,result).unwrap_or_else(|e|trampoline_error(e));
    let [_,_,_,entry_sp,return_ip,_,_,_]=observation.words;
    check_tramp("frame",entry_sp,trampoline::FRAME_BYTES,continuity::Role::Rw);
    check_tramp("return",return_ip,15,continuity::Role::Rx);
    let final_state=transition_state();
    let final_regs=continuity_registers();
    if !post_state.same_controls(final_state)||post_regs!=final_regs||
        stack::check_guard().is_err(){trampoline_error(trampoline::Error::Changed);}
    log(Info,"trampoline",format_args!("audit=ok result={} cr0={:#x} cr3={:#x} cr4={:#x} efer={:#x} flags={:#x} cs={:#x} frame_rsp={:#x} return={:#x} record_unchanged=true guard=ok active=false",
        result,final_state.cr0,final_state.cr3,final_state.cr4,final_state.efer,final_state.flags,final_state.cs,entry_sp,return_ip));
    activation_audits|=activation::TRAMPOLINE;
    // Pure policy gate based on the real BSP and all reported CPU records.
    // Even a passing single-CPU candidate is not an AP-quiescence proof.
    let actual_cpu=topology_cpu();
    let mut cpu_view=actual_cpu;
    if cfg!(feature="test-topology-id"){
        cpu_view.ebx^=1<<24;
        log(Info,"cpu-topology",format_args!("inject leaf1_ebx original={:#x} view={:#x}",actual_cpu.ebx,cpu_view.ebx));
    }
    if cfg!(feature="test-topology-possible"){
        let e=smp::Entry{kind:9,uid:0x80000000,id:128,flags:2};
        log(Info,"cpu-topology",format_args!("record kind={} uid={} id={} flags={:#x} injected=true",e.kind,e.uid,e.id,e.flags));
        cpu_inventory.add(e);
    }
    let topology_gate=smp::evaluate(cpu_roots_ok,&cpu_inventory,cpu_view);
    if !final_state.same_controls(transition_state())||final_regs!=continuity_registers()||
        actual_cpu!=topology_cpu_quiet(){trampoline_error(trampoline::Error::Changed);}
    log(Info,"cpu-topology",format_args!("gate blockers={:#x} records={} enabled={} online_only={} disabled={} bsp_id={} bsp_matches={} logical_max={} level_max={} single_cpu_eligible={} cpu_plan_blockers={:#x} ap_quiescence=unverified activation_blocked=true active=false",
        topology_gate.blockers,cpu_inventory.entries().len(),topology_gate.enabled,topology_gate.online,
        topology_gate.disabled,topology_gate.id,topology_gate.bsp_matches,topology_gate.logical_max,
        topology_gate.level_max,topology_gate.blockers==0,plan.blockers));
    let mp_gate=info.mp.compare(cpu_roots_ok&&cpu_inventory.complete&&!cpu_inventory.invalid,
        cpu_inventory.entries().iter().map(|e|(e.id,e.flags&1!=0)),topology_gate.id);
    log(Info,"mp",format_args!("gate blockers={:#x} matched={} madt_records={} firmware_eligible={} topology_blockers={:#x} combined_single_cpu_eligible={} ap_quiescence=unverified activation_blocked=true active=false",
        mp_gate.blockers,mp_gate.matched,mp_gate.madt_count,mp_gate.blockers==0,topology_gate.blockers,
        mp_gate.blockers==0&&topology_gate.blockers==0));
    // Bind the combined decision to the complete last audited inactive
    // arena and observed controls. Keep the existing root on every path.
    let digest_arena=|alternate:bool|{
        let mut d=pte::Digest::new();
        for f in 0..arena::CAPACITY{for slot in 0..arena::WORDS{
            let address=arena_span.base()+f as u64*arena::PAGE+slot as u64*8;
            let mut word=fresh.backing().read_word(f,slot);
            if alternate&&cfg!(feature="test-activation-arena")&&f==arena::CAPACITY-1&&slot==arena::WORDS-1{
                let old=word;word^=1;
                log(Info,"activation",format_args!("inject arena address={:#x} original={:#x} word={:#x}",address,old,word));
            }
            d.observe(address,word);
        }}
        d.value()
    };
    let before_digest=digest_arena(false);
    if before_digest!=audited_digest{activation_error(activation::Error::ArenaChanged);}
    let decision_state=transition_state();
    if !final_state.same_controls(decision_state)||final_regs!=continuity_registers()||actual_cpu!=topology_cpu_quiet(){
        activation_error(activation::Error::ControlsChanged);
    }
    let evidence=activation::Evidence{
        controls:[decision_state.cr0,decision_state.cr3,decision_state.cr4,decision_state.efer,
            decision_state.flags&transition::CONTROL_FLAGS,u64::from(decision_state.cs)|(u64::from(format.bits())<<16)|(u64::from(depth)<<24)],
        target:candidate_root,arena_digest:before_digest,trampoline_receipt:record.words[15],mp_receipt,
        cpu:plan.blockers,topology:topology_gate.blockers,mp:mp_gate.blockers,
        ram_blocked,framebuffer_blocked:fb_blocked,audits:activation_audits,
    };
    let mut decision=activation::Record::new(evidence).unwrap_or_else(|e|activation_error(e));
    log(Info,"activation",format_args!("pre audited_digest={:#018x} read_digest={:#018x} words={} bytes={} lifetime=stack-preflight",audited_digest,before_digest,activation::WORDS,activation::BYTES));
    for (i,w) in decision.words.iter().enumerate(){log(Info,"activation",format_args!("record index={} word={:#018x}",i,w));}
    if cfg!(feature="test-activation-checksum"){
        let old=decision.words[19];decision.words[19]^=1;
        log(Info,"activation",format_args!("inject checksum index=19 original={:#x} word={:#x}",old,decision.words[19]));
    }
    if cfg!(feature="test-activation-stale"){
        let old=decision.words[10];decision.words[10]^=1;
        decision.words[19]=activation::checksum(&decision.words[..19]);
        log(Info,"activation",format_args!("inject stale index=10 original={:#x} word={:#x} resealed={:#x}",old,decision.words[10],decision.words[19]));
    }
    let decision_blockers=decision.validate(evidence).unwrap_or_else(|e|activation_error(e));
    let after_digest=digest_arena(true);
    if after_digest!=before_digest{activation_error(activation::Error::ArenaChanged);}
    if !decision_state.same_controls(transition_state())||final_regs!=continuity_registers()||
        actual_cpu!=topology_cpu_quiet()||stack::check_guard().is_err(){activation_error(activation::Error::ControlsChanged);}
    log(Info,"activation",format_args!("decision=retain-inherited blockers={:#x} cpu={:#x} topology={:#x} mp={:#x} ram_blocked={} framebuffer_blocked={} audits={:#x} deferred={:#x} root={:#x} target={:#x} arena_digest={:#018x} checksum={:#018x} readback=ok active=false",
        decision_blockers,evidence.cpu,evidence.topology,evidence.mp,evidence.ram_blocked,evidence.framebuffer_blocked,evidence.audits,
        activation::DEFERRED,decision_state.cr3,candidate_root,after_digest,decision.words[19]));
    // Durable for this kernel lifetime, not a persistent-on-disk record.
    // The global page is registered and reserved before any allocator use.
    let recovery_ptr=core::ptr::addr_of_mut!(RECOVERY_SLOT);
    let recovery_base=recovery_ptr as u64;
    let recovery_range=resource(Kind::Recovery);
    if recovery_range.start!=recovery_base||recovery_range.bytes()!=recovery::PAGE||
        recovery_base%recovery::PAGE!=0||!extent.contains(recovery_base,recovery::PAGE)||
        !reservations.contains_page(recovery_base)||info.check_retained_range(recovery_base,recovery::PAGE).is_err()||
        layout.ranges().iter().any(|r|r.kind!=Kind::Recovery&&r.start<recovery_range.end&&recovery_base<r.end)||
        memory.plan.regions().iter().any(|r|r.start<recovery_range.end&&recovery_base<r.end){
        recovery_error(recovery::Error::Ownership);
    }
    let mapped_recovery=continuity::range(recovery_base,recovery::PAGE,continuity::Role::Rw,|va|{
        let mut p=lookup(va)?;
        if cfg!(feature="test-recovery-map"){
            let original=p.target_flags;p.target_flags^=2;
            log(Info,"recovery",format_args!("inject mapping va={:#x} original={:#x} flags={:#x}",va,original,p.target_flags));
        }
        Some(p)
    }).unwrap_or_else(|_|recovery_error(recovery::Error::Mapping));
    let old_recovery=paging::translate_flags(cr3,five,recovery_base,read_entry).unwrap_or_else(||recovery_error(recovery::Error::Mapping));
    if mapped_recovery!=1||old_recovery.physical!=recovery_base||
        !decision_state.same_controls(transition_state()){recovery_error(recovery::Error::Mapping);}
    log(Info,"recovery",format_args!("page base={:#x} end={:#x} bytes={} old_pa={:#x} old_leaf={} target_flags={:#018x} owner=image-static exclusive=true retained=true reserved=true pmm_excluded=true old_rw=true target_rw_nx=true active=false",
        recovery_base,recovery_range.end,recovery::PAGE,old_recovery.physical,old_recovery.size,continuity::Role::Rw.flags()));
    let recovery_record=recovery::Record::new(recovery_base,record.words,decision.words,[geometry.base,geometry.floor,geometry.top,geometry.entry]).unwrap_or_else(|e|recovery_error(e));
    recovery::Slot::publish(recovery_ptr,&recovery_record).unwrap_or_else(|e|recovery_error(e));
    let recovered=recovery::Slot::verify(recovery_ptr,&recovery_record).unwrap_or_else(|e|recovery_error(e));
    for (i,w) in recovered.words.iter().enumerate(){log(Info,"recovery",format_args!("record index={} word={:#018x}",i,w));}
    log(Info,"recovery",format_args!("published base={:#x} generation=1 state=prepared bytes={} words={} checksum={:#018x} marker={:#018x} padding_words={} zero_before=true readback=ok armed=false active=false",
        recovery_base,recovery::BYTES,recovery::WORDS,recovered.words[recovery::CHECKSUM],recovery::MARKER,recovery::CAPACITY-recovery::WORDS-1));
    if cfg!(feature="test-recovery-checksum"){
        let p=recovery_ptr.cast::<u64>().add(12);
        let old=core::ptr::read_volatile(p);core::ptr::write_volatile(p,old^1);
        log(Info,"recovery",format_args!("inject checksum index=12 original={:#x} word={:#x}",old,old^1));
    }
    if cfg!(feature="test-recovery-padding"){
        let p=recovery_ptr.cast::<u64>().add(recovery::CAPACITY-2);
        let old=core::ptr::read_volatile(p);core::ptr::write_volatile(p,old^1);
        log(Info,"recovery",format_args!("inject padding index=510 original={:#x} word={:#x}",old,old^1));
    }
    if cfg!(feature="test-recovery-geometry"){
        let mut bad=recovered;
        let old=bad.words[47];bad.words[47]-=8;
        bad.words[recovery::CHECKSUM]=recovery::digest(&bad.words[..recovery::CHECKSUM]);
        let p=recovery_ptr.cast::<u64>();
        p.add(47).write_volatile(bad.words[47]);
        p.add(recovery::CHECKSUM).write_volatile(bad.words[recovery::CHECKSUM]);
        log(Info,"recovery",format_args!("inject geometry index=47 original={:#x} word={:#x} resealed={:#x}",old,bad.words[47],bad.words[recovery::CHECKSUM]));
    }
    recovery::Slot::verify(recovery_ptr,&recovery_record).unwrap_or_else(|e|recovery_error(e));
    if !decision_state.same_controls(transition_state())||final_regs!=continuity_registers()||
        actual_cpu!=topology_cpu_quiet()||stack::check_guard().is_err(){recovery_error(recovery::Error::Controls);}
    // Actual alternate-stack leaf test: every control/mapping precondition
    // is checked before invoking the tightly bounded assembly. It returns
    // to the BSP stack before any Rust frame, logging or allocator activity.
    let (alt_start,alt_end,alt_leaf,alt_return)=alternate::code();
    let mut alt_obs=alternate::Observation::default();
    let alt_addr=&mut alt_obs as *mut _ as u64;
    let bound_record=recovery::Slot::verify(recovery_ptr,&recovery_record).unwrap_or_else(|e|recovery_error(e));
    let alt_state=transition_state();
    let alt_context=alternate::Context{stack:bound_record.stack(),bsp_floor:guard.end(),bsp_top:bounds.top,
        record:recovery_base,obs:alt_addr,cr3:alt_state.cr3,cr4:alt_state.cr4,flags:alt_state.flags,
        checksum:bound_record.words[recovery::CHECKSUM],start:alt_start,end:alt_end,leaf:alt_leaf,returned:alt_return};
    alt_context.check().unwrap_or_else(|e|alternate_error(e));
    if alt_context.stack!=[geometry.base,geometry.floor,geometry.top,geometry.entry]||
        !decision_state.same_controls(alt_state)||final_regs!=continuity_registers(){alternate_error(alternate::Error::Controls);}
    for (name,start,bytes,role) in [
        ("code",alt_start,alt_end-alt_start,continuity::Role::Rx),
        ("record",recovery_base,recovery::PAGE,continuity::Role::Rw),
        ("observation",alt_addr,alternate::OBS_BYTES,continuity::Role::Rw),
        ("frame",geometry.entry,recovery_stack::FRAME_BYTES,continuity::Role::Rw)]{
        let pages=continuity::range(start,bytes,role,lookup).unwrap_or_else(|_|alternate_error(alternate::Error::Buffer));
        log(Info,"alternate",format_args!("range name={} start={:#x} end={:#x} pages={} role={} old=ok target=ok",name,start,start+bytes,pages,role.label()));
    }
    let alt_hash=trampoline::hash((alt_start..alt_end).map(|a|core::ptr::read_volatile(a as *const u8)));
    log(Info,"alternate",format_args!("code start={:#x} end={:#x} leaf={:#x} return={:#x} bytes={} hash={:#018x} abi=win64",
        alt_start,alt_end,alt_leaf,alt_return,alt_end-alt_start,alt_hash));
    log(Info,"alternate",format_args!("pre record={:#x} observation={:#x} top={:#x} checksum={:#018x}",recovery_base,alt_addr,geometry.top,alt_context.checksum));
    recovery_stack::Storage::verify(recovery_stack_ptr).unwrap_or_else(|e|recovery_stack_error(e));
    let mut requested_top=geometry.top;
    if cfg!(feature="test-alternate-top"){
        requested_top-=16;
        log(Info,"alternate",format_args!("inject top original={:#x} requested={:#x}",geometry.top,requested_top));
    }
    let alt_before=stack::rsp();
    bounds.check_live(alt_before).unwrap_or_else(|_|alternate_error(alternate::Error::Frame));
    let alt_result=alternate::probe(recovery_ptr.cast::<u8>(),&mut alt_obs,requested_top);
    let alt_after=stack::rsp();
    if alt_before!=alt_after||!alt_state.same_controls(transition_state())||final_regs!=continuity_registers()||
        actual_cpu!=topology_cpu_quiet()||stack::check_guard().is_err(){alternate_error(alternate::Error::Controls);}
    for (i,w) in alt_obs.words.iter().enumerate(){log(Info,"alternate",format_args!("sample index={} word={:#018x}",i,w));}
    log(Info,"alternate",format_args!("returned result={} bsp_before={:#x} bsp_after={:#x} root={:#x}",alt_result,alt_before,alt_after,transition_state().cr3));
    if alt_result!=1{
        recovery_stack::Storage::verify(recovery_stack_ptr).unwrap_or_else(|e|recovery_stack_error(e));
        log(Info,"alternate",format_args!("not_switched stack_zero=true"));
        alternate_error(alternate::Error::Result);
    }
    let real_frame=recovery_stack::Storage::finish_leaf(recovery_stack_ptr,geometry,alt_return,alt_context.checksum)
        .unwrap_or_else(|e|recovery_stack_error(e));
    log(Info,"alternate",format_args!("frame entry={:#x} words={:#018x},{:#018x},{:#018x},{:#018x},{:#018x} scrub=ok",
        geometry.entry,real_frame[0],real_frame[1],real_frame[2],real_frame[3],real_frame[4]));
    if cfg!(feature="test-alternate-observation"){
        let old=alt_obs.words[2];alt_obs.words[2]^=8;
        log(Info,"alternate",format_args!("inject observation index=2 original={:#x} word={:#x}",old,alt_obs.words[2]));
    }
    alt_context.validate(alt_obs,alt_result).unwrap_or_else(|e|alternate_error(e));
    let source_frame=alt_obs.words[0];
    let source_pages=continuity::range(source_frame,40,continuity::Role::Rw,lookup)
        .unwrap_or_else(|_|alternate_error(alternate::Error::Frame));
    log(Info,"alternate",format_args!("range name=bsp_frame start={:#x} end={:#x} pages={} role=rw old=ok target=ok",source_frame,source_frame+40,source_pages));
    recovery::Slot::verify(recovery_ptr,&recovery_record).unwrap_or_else(|e|recovery_error(e));
    if !alt_state.same_controls(transition_state())||final_regs!=continuity_registers()||
        actual_cpu!=topology_cpu_quiet()||stack::check_guard().is_err(){alternate_error(alternate::Error::Controls);}
    log(Info,"alternate",format_args!("audit=ok entry={:#x} return={:#x} original_rsp={:#x} restored_rsp={:#x} root={:#x} checksum={:#018x} guard=ok scrub=ok switched=true candidate_active=false",
        alt_obs.words[2],alt_obs.words[3],source_frame,alt_obs.words[6],alt_obs.words[7],alt_context.checksum));
    // Bind both the actual alternate-stack receipt and the earlier
    // activation/recovery records to fresh, independent preflight reads.
    let switch_state=transition_state();
    let fresh_cpu=topology_cpu_quiet();
    let cp1=core::arch::x86_64::__cpuid(1);
    let cp0=core::arch::x86_64::__cpuid(0).eax;
    let (fresh_b7,fresh_c7)=if cp0>=7{let c=core::arch::x86_64::__cpuid_count(7,0);(c.ebx,c.ecx)}else{(0,0)};
    let fresh_ext=core::arch::x86_64::__cpuid(0x80000001).edx;
    let fresh_width=(core::arch::x86_64::__cpuid(0x80000008).eax&255) as u8;
    if !decision_state.same_controls(switch_state)||final_regs!=continuity_registers()||fresh_cpu!=actual_cpu||
        (cp0,cp1.edx,cp1.ecx,fresh_b7,fresh_c7,fresh_ext,fresh_width)!=(max_basic,caps.edx,caps.ecx,caps.ebx7,caps.ecx7,caps.ext_edx,caps.width){
        switchplan_error(switchplan::Error::Changed);
    }
    let topology_again=smp::evaluate(cpu_roots_ok,&cpu_inventory,cpu_view);
    let mp_again=info.mp.compare(cpu_roots_ok&&cpu_inventory.complete&&!cpu_inventory.invalid,
        cpu_inventory.entries().iter().map(|e|(e.id,e.flags&1!=0)),topology_again.id);
    let mp_wire_again=u32::from_le_bytes(wire[mp_checksum_at..mp_checksum_at+4].try_into().unwrap());
    if topology_again!=topology_gate||mp_again!=mp_gate||mp_wire_again!=mp_receipt||
        decision.validate(evidence)!=Ok(decision_blockers)||evidence.audits!=activation::ALL_AUDITS{
        switchplan_error(switchplan::Error::Changed);
    }
    let late_inherited=inherited_fingerprint(true);
    let late_arena=digest_arena(false);
    let late_pat=if pat_supported{switch_msr(0x277)}else{0};
    let late_mtrr=switch_mtrr_digest(format.bits(),mtrr_supported);
    if late_inherited!=inherited_baseline{
        log(Info,"switchplan",format_args!("inherited changed baseline={:#018x} read={:#018x}",inherited_baseline,late_inherited));
        switchplan_error(switchplan::Error::Changed);
    }
    if late_arena!=after_digest||late_pat!=pat_raw||late_mtrr!=mtrr_baseline||
        (ram.blocked()||aliases.blocked(Some((0,6))))!=ram_blocked{
        switchplan_error(switchplan::Error::Changed);
    }
    let mut late_global=0u64;
    for f in 0..arena::CAPACITY{for slot in 0..arena::WORDS{if fresh.backing().read_word(f,slot)&256!=0{late_global+=1;}}}
    if late_global!=candidate_globals{switchplan_error(switchplan::Error::Changed);}
    let actual_plan=transition::plan(caps,switch_state,depth,candidate_root,ram_blocked||fb_blocked,late_global);
    let mut switch_view=switch_state;switch_view.cr4=view.cr4;
    let view_plan=transition::plan(caps,switch_view,depth,candidate_root,ram_blocked||fb_blocked,late_global);
    if view_plan.blockers!=plan.blockers||view_plan.actions()!=plan.actions(){switchplan_error(switchplan::Error::Changed);}
    if guard_walk.verify(guard,|f,s|Some(fresh.backing().read_word(f,s)),|_,_|{}).ok()!=Some(63)||
        guard_walk.verify(recovery_guard,|f,s|Some(fresh.backing().read_word(f,s)),|_,_|{}).ok()!=Some(15)||
        stack::check_guard().is_err()||recovery_stack::Storage::verify(recovery_stack_ptr).is_err(){
        switchplan_error(switchplan::Error::Changed);
    }
    for (start,bytes,role) in [(alt_start,alt_end-alt_start,continuity::Role::Rx),
        (recovery_base,recovery::PAGE,continuity::Role::Rw),(alt_addr,alternate::OBS_BYTES,continuity::Role::Rw),
        (geometry.floor,geometry.top-geometry.floor,continuity::Role::Rw),(source_frame,40,continuity::Role::Rw)]{
        continuity::range(start,bytes,role,lookup).unwrap_or_else(|_|switchplan_error(switchplan::Error::Changed));
    }
    let late_alt_hash=trampoline::hash((alt_start..alt_end).map(|a|core::ptr::read_volatile(a as *const u8)));
    let late_record=recovery::Slot::verify(recovery_ptr,&recovery_record).unwrap_or_else(|_|switchplan_error(switchplan::Error::Changed));
    alt_context.validate(alt_obs,alt_result).unwrap_or_else(|_|switchplan_error(switchplan::Error::Sample));
    if late_alt_hash!=alt_hash||late_record!=bound_record||!switch_state.same_controls(transition_state()){
        switchplan_error(switchplan::Error::Changed);
    }
    log(Info,"switchplan",format_args!("recheck=ok inherited={:#018x} arena={:#018x} pat={:#018x} mtrr={:#018x} code={:#018x} live_cpu={:#x} view_cpu={:#x} topology={:#x} mp={:#x} globals={} guards=ok controls=unchanged active=false",
        late_inherited,late_arena,late_pat,late_mtrr,late_alt_hash,actual_plan.blockers,view_plan.blockers,topology_again.blockers,mp_again.blockers,late_global));
    let switch_evidence=switchplan::Evidence{
        controls:evidence.controls,target:candidate_root,view_cr4:switch_view.cr4,live_cpu:actual_plan.blockers,view_cpu:view_plan.blockers,
        activation_checksum:decision.words[19],activation_blockers:decision_blockers,recovery_checksum:late_record.words[recovery::CHECKSUM],
        arena_digest:late_arena,inherited_digest:late_inherited,pat:late_pat,mtrr_digest:late_mtrr,
        code:[alt_start,alt_end,alt_leaf,alt_return,late_alt_hash],stack:late_record.stack(),slot:recovery_base,obs:alt_addr,
        sample:alt_obs.words,frame:real_frame};
    let model=switch_evidence.model().unwrap_or_else(|e|switchplan_error(e));
    if model.allowed&&(model.forward().len()!=view_plan.actions().len()||
        !model.forward().iter().zip(view_plan.actions()).all(|(a,b)|{let (name,value)=b.data();a.label()==name&&a.value==value})){
        switchplan_error(switchplan::Error::Sequence);
    }
    let mut switch_record=switchplan::Record::new(switch_evidence).unwrap_or_else(|e|switchplan_error(e));
    for (i,w) in switch_record.words.iter().enumerate(){log(Info,"switchplan",format_args!("record index={} word={:#018x}",i,w));}
    if cfg!(feature="test-switchplan-stale"){
        let old=switch_record.words[24];switch_record.words[24]^=1;
        switch_record.words[switchplan::CHECKSUM]=switchplan::checksum(&switch_record.words[..switchplan::CHECKSUM]);
        log(Info,"switchplan",format_args!("inject stale index=24 original={:#x} word={:#x} resealed={:#x}",old,switch_record.words[24],switch_record.words[switchplan::CHECKSUM]));
    }
    if cfg!(feature="test-switchplan-policy"){
        let old=switch_record.words[46];switch_record.words[46]&=!switchplan::DEFERRED;
        switch_record.words[switchplan::CHECKSUM]=switchplan::checksum(&switch_record.words[..switchplan::CHECKSUM]);
        log(Info,"switchplan",format_args!("inject policy index=46 original={:#x} word={:#x} resealed={:#x}",old,switch_record.words[46],switch_record.words[switchplan::CHECKSUM]));
    }
    let switch_blockers=switch_record.validate(switch_evidence).unwrap_or_else(|e|switchplan_error(e));
    let mut simulated=model.initial;
    for (i,&a) in model.forward().iter().enumerate(){
        simulated=model.apply(simulated,a).unwrap_or_else(|e|switchplan_error(e));
        log(Info,"switchplan",format_args!("forward index={} op={} value={:#x} root={:#x} cr4={:#x}",i,a.label(),a.value,simulated.root,simulated.cr4));
    }
    for prefix in 0..=model.forward().len(){
        let mut state=model.prefix(prefix).unwrap_or_else(|e|switchplan_error(e));
        let rollback=model.rollback(prefix).unwrap_or_else(|e|switchplan_error(e));
        log(Info,"switchplan",format_args!("prefix index={} root={:#x} cr4={:#x} rollback_steps={}",prefix,state.root,state.cr4,rollback.actions().len()));
        for (i,&a) in rollback.actions().iter().enumerate(){
            state=model.apply(state,a).unwrap_or_else(|e|switchplan_error(e));
            log(Info,"switchplan",format_args!("rollback prefix={} index={} op={} value={:#x} root={:#x} cr4={:#x}",prefix,i,a.label(),a.value,state.root,state.cr4));
        }
        if state!=model.initial{switchplan_error(switchplan::Error::Sequence);}
        log(Info,"switchplan",format_args!("restored prefix={} root={:#x} cr4={:#x}",prefix,state.root,state.cr4));
    }
    if !switch_state.same_controls(transition_state())||final_regs!=continuity_registers()||actual_cpu!=topology_cpu_quiet()||
        digest_arena(false)!=late_arena||inherited_fingerprint(false)!=late_inherited||stack::check_guard().is_err()||
        recovery_stack::Storage::verify(recovery_stack_ptr).is_err()||recovery::Slot::verify(recovery_ptr,&recovery_record).is_err(){
        switchplan_error(switchplan::Error::Changed);
    }
    log(Info,"switchplan",format_args!("decision=retain-inherited blockers={:#x} model_allowed={} view_diff={} forward={} prefixes={} digest={:#018x} checksum={:#018x} root={:#x} target={:#x} armed=false executed=false",
        switch_blockers,model.allowed,switch_view.cr4!=switch_state.cr4,model.forward().len(),model.forward().len()+1,
        switch_record.words[48],switch_record.words[switchplan::CHECKSUM],switch_state.cr3,candidate_root));
    // Part 87: audit the actual linked executor, NOT an invocation.
    // The exported address is a static byte symbol, and the first actual
    // instruction jumps directly to the reject return. No body entry exists
    // in the Rust call graph, and all prior recovery blockers are retained.
    let mut exec_code=switch_executor::linked();
    if cfg!(feature="test-executor-layout"){
        let old=exec_code.0[3];exec_code.0[3]+=1;
        log(Info,"executor",format_args!("inject layout index=3 original={:#x} word={:#x}",old,exec_code.0[3]));
    }
    exec_code.check().unwrap_or_else(|e|executor_error(e));
    let exec_hash=exec_code.audit(|a,n|{
        let pages=continuity::range(a,n,continuity::Role::Rx,|va|{
            let p=lookup(va)?;
            if cfg!(feature="test-executor-map")&&va==a&!4095{
                log(Info,"executor",format_args!("inject mapping page={:#x} original={:#x} word={:#x}",va,p.target_flags,p.target_flags|1<<63));
                return Some(continuity::Page{target_flags:p.target_flags|1<<63,..p});
            }
            Some(p)
        });
        if let Ok(pages)=pages{
            log(Info,"executor",format_args!("range name=code start={:#x} end={:#x} pages={} role=rx old=ok target=ok",a,a+n,pages));
            true
        }else{false}
    },|a|{
        let b=core::ptr::read_volatile(a as *const u8);
        if cfg!(feature="test-executor-byte")&&a==exec_code.0[4]{
            log(Info,"executor",format_args!("inject byte offset={} original={:#x} word={:#x}",a-exec_code.0[0],b,b^1));
            b^1
        }else{b}
    }).unwrap_or_else(|e|executor_error(e));
    let [ex_start,ex_body,ex_load,ex_sample,ex_restore,ex_restored,ex_reject,ex_trap,ex_end]=exec_code.0;
    log(Info,"executor",format_args!("code start={:#x} body={:#x} load={:#x} sample={:#x} restore={:#x} restored={:#x} reject={:#x} trap={:#x} end={:#x} bytes={} hash={:#018x} abi=win64",
        ex_start,ex_body,ex_load,ex_sample,ex_restore,ex_restored,ex_reject,ex_trap,ex_end,switch_executor::BYTES,exec_hash));
    // Prospective alternate-stack call frame includes the pre-switch
    // PUSHFQ word and Win64 return/home space. No live frame is fabricated.
    for (name,start,end) in [
        ("frame",geometry.entry-8,geometry.top),
        ("stack",geometry.floor,geometry.top),
        ("record",recovery_base,recovery_base+recovery::PAGE)]{
        let pages=continuity::range(start,end-start,continuity::Role::Rw,lookup)
            .unwrap_or_else(|_|executor_error(switch_executor::Error::Mapping));
        log(Info,"executor",format_args!("range name={} start={:#x} end={:#x} pages={} role=rw old=ok target=ok",name,start,end,pages));
    }
    let exec_policy=switch_executor::Policy{blockers:switch_blockers,root:switch_state.cr3,target:candidate_root,
        cr4:switch_state.cr4,view:switch_view.cr4,flags:switch_state.flags,steps:model.forward().len() as u64,width:format.bits()};
    let exec_gate=exec_policy.gate().unwrap_or_else(|e|executor_error(e));
    if exec_gate&switch_executor::LOCKED==0||!switch_state.same_controls(transition_state())||final_regs!=continuity_registers()||
        actual_cpu!=topology_cpu_quiet()||stack::check_guard().is_err()||recovery_stack::Storage::verify(recovery_stack_ptr).is_err(){
        executor_error(switch_executor::Error::Changed);
    }
    log(Info,"executor",format_args!("audit=ok plan={:#018x} gate={:#x} compatible={} entry=reject body=unreachable cr3_writes=2 called=false executed=false root={:#x} target={:#x}",
        switch_record.words[switchplan::CHECKSUM],exec_gate,exec_gate&switch_executor::UNSUPPORTED==0,switch_state.cr3,candidate_root));
    log(Info,"continuity",format_args!("recovery pre_switch=retain-inherited post_switch=restore-inherited-root trampoline=linked-dry-run ap_quiescence=unverified guard_unmap=detached-only"));
    core::mem::drop(fresh);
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
    assert!(!reservations.contains_page(a) && !reservations.contains_page(b));
    // A real reserved page must not be accepted by the recycling API.
    let snapshot=(frames.allocations,frames.releases,frames.remaining);
    assert!(reservations.contains_page(first_reserved));
    assert_eq!(frames.free_page(first_reserved),Err(boot::FreeError::Invalid));
    assert_eq!((frames.allocations,frames.releases,frames.remaining),snapshot);
    assert!(!extent.contains_page(a) && !extent.contains_page(b));
    assert!(!table_frames.contains(a) && !table_frames.contains(b));
    assert!(!hierarchy.contains(a) && !hierarchy.contains(b));
    let snapshot=(frames.allocations,frames.releases,frames.remaining);
    for f in hierarchy.frames() {
        assert_eq!(frames.free_page(f.base),Err(boot::FreeError::Invalid));
    }
    assert_eq!((frames.allocations,frames.releases,frames.remaining),snapshot);
    log(Info,"paging",format_args!("table_allocated_outside=true table_free=rejected frames={}",table_frames.frames().len()));
    log(Info,"paging",format_args!("hierarchy_allocated_outside=true hierarchy_free=rejected frames={}",full_count));
    let snapshot=(frames.allocations,frames.releases,frames.remaining);
    assert_eq!(frames.free_page(extent.base()),Err(boot::FreeError::Invalid));
    assert_eq!((frames.allocations,frames.releases,frames.remaining),snapshot);
    log(Info,"image",format_args!("allocated_outside=true image_free=rejected addr={:#x}",extent.base()));
    log(Info,"reservations",format_args!("allocated_outside=true protected_free=rejected addr={:#x}",first_reserved));
    assert!(!(arena_span.base()..arena_span.end()).contains(&a)&&!(arena_span.base()..arena_span.end()).contains(&b));
    let snapshot=(frames.allocations,frames.releases,frames.remaining);
    for f in arena_span.frames() {
        assert_eq!(frames.free_page(f),Err(boot::FreeError::Invalid));
    }
    assert_eq!((frames.allocations,frames.releases,frames.remaining),snapshot);
    log(Info,"arena",format_args!("pmm_exclusion=ok frames={}",arena::CAPACITY));
    let guard_snapshot=(frames.allocations,frames.releases,frames.remaining);
    if a==guard.base()||b==guard.base()||frames.free_page(guard.base())!=Err(boot::FreeError::Invalid)||
        guard_snapshot!=(frames.allocations,frames.releases,frames.remaining){guard_error(guard::Error::Ownership);}
    log(Info,"guard",format_args!("pmm_exclusion=ok frame={:#x} free=rejected counters=unchanged",guard.base()));
    let rs_snapshot=(frames.allocations,frames.releases,frames.remaining);
    for va in (recovery_guard.base()..recovery_guard.top()).step_by(4096){
        if a==va||b==va||frames.free_page(va)!=Err(boot::FreeError::Invalid){recovery_stack_error(recovery_stack::Error::Ownership);}
    }
    if rs_snapshot!=(frames.allocations,frames.releases,frames.remaining){recovery_stack_error(recovery_stack::Error::Ownership);}
    log(Info,"recovery-stack",format_args!("pmm_exclusion=ok frames=16 base={:#x} free=rejected counters=unchanged",recovery_guard.base()));
    let recovery_snapshot=(frames.allocations,frames.releases,frames.remaining);
    if a==recovery_base||b==recovery_base||frames.free_page(recovery_base)!=Err(boot::FreeError::Invalid)||
        recovery_snapshot!=(frames.allocations,frames.releases,frames.remaining){recovery_error(recovery::Error::Ownership);}
    log(Info,"recovery",format_args!("pmm_exclusion=ok frame={:#x} free=rejected counters=unchanged",recovery_base));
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
    let final_rsp=stack::rsp();
    if let Err(e)=bounds.check_live(final_rsp).and_then(|_|stack::check_guard()) {
        kernel_stack_error(e)
    }
    let late_recovery=recovery::Slot::verify(recovery_ptr,&recovery_record).unwrap_or_else(|e|recovery_error(e));
    let final_cr3:u64;
    asm!("mov {}, cr3",out(reg) final_cr3,options(nomem,nostack,preserves_flags));
    if final_cr3!=cr3{recovery_error(recovery::Error::Controls);}
    log(Info,"recovery",format_args!("retained=ok base={:#x} checksum={:#018x} marker={:#018x} after_pmm_heap=true root={:#x} armed=false active=false",
        recovery_base,late_recovery.words[recovery::CHECKSUM],recovery::MARKER,final_cr3));
    recovery_stack::Storage::verify(recovery_stack_ptr).unwrap_or_else(|e|recovery_stack_error(e));
    log(Info,"recovery-stack",format_args!("retained=ok base={:#x} canary=ok usable_zero=true root={:#x} active=false",recovery_guard.base(),final_cr3));
    if switch_record.validate(switch_evidence)!=Ok(switch_blockers)||
        !switch_state.same_controls(transition_state()){switchplan_error(switchplan::Error::Changed);}
    log(Info,"switchplan",format_args!("retained=ok checksum={:#018x} root={:#x} executed=false",
        switch_record.words[switchplan::CHECKSUM],final_cr3));
    // Repeat exact linked-byte comparison and policy after PMM/heap tests.
    // The preflight mapping evidence is retained; no candidate execution.
    if exec_code.audit(|a,n|{
        let lo=a&!4095;let hi=(a+n+4095)&!4095;
        (lo..hi).step_by(4096).all(|va|paging::translate_flags(cr3,five,va,|addr|{
            if !hierarchy.contains(addr&!4095){return None;}read_entry(addr)
        }).is_some_and(|p|p.physical==va&&!p.nx&&(!p.user||!controls.smep)&&(!p.user||!controls.smap||controls.ac)))
    },|a|core::ptr::read_volatile(a as *const u8))!=Ok(exec_hash)||
        exec_policy.gate()!=Ok(exec_gate)||final_cr3!=exec_policy.root{
        executor_error(switch_executor::Error::Changed);
    }
    log(Info,"executor",format_args!("retained=ok hash={:#018x} gate={:#x} root={:#x} called=false executed=false",exec_hash,exec_gate,final_cr3));
    log(Info,"stack",format_args!("final_rsp={:#x} guard=ok aligned=true",final_rsp));
    serial(b"\r\nVEYRA_PART00087_READY\r\n");
    log(Info, "kernel", format_args!("Boot test complete"));
    serial(b"\r\nVEYRA_KERNEL_BOOT_OK\r\n");
    stop()
}

fn device_pte_error(e:pte::Error)->! {
    log(Error,"device-pte",format_args!("Rejected device word: {:?}",e));
    serial(b"\r\nVEYRA_BOOT_ERROR DEVICE_PTE\r\n");
    stop()
}

fn alias_error(e:alias::Error)->! {
    log(Error,"alias",format_args!("Rejected alias scan: {:?}",e));
    if let Some(s)=unsafe { DISPLAY } { s.error("PAGING ALIAS ERROR"); }
    serial(b"\r\nVEYRA_BOOT_ERROR CACHE_ALIAS_SCAN\r\n");
    stop()
}

unsafe fn capture_mtrr(width:u8,supported:bool)->(Option<mtrr::Snapshot>,u64){
    let cpu=core::arch::x86_64::__cpuid(0);
    log(Info,"mtrr",format_args!("support={} physical_bits={} vendor={:08x}{:08x}{:08x} bsp_only=true",
        supported,width,cpu.ebx,cpu.edx,cpu.ecx));
    let mut digest=pte::Digest::new();
    if !supported{return (None,digest.value());}
    let snap=mtrr::Snapshot::capture(width,|index|{
        let (lo,hi):(u32,u32);
        asm!("rdmsr",in("ecx")index,out("eax")lo,out("edx")hi,options(nomem,nostack,preserves_flags));
        let actual=((hi as u64)<<32)|lo as u64;
        digest.observe(u64::from(index),actual);
        log(Info,"mtrr",format_args!("msr index={:#x} value={:#018x}",index,actual));
        let value=if cfg!(feature="test-mtrr-default")&&index==mtrr::DEFAULT{
            actual|0x100
        }else if cfg!(feature="test-mtrr-mask")&&index==0x201{
            // Force a valid pair with a forbidden mask bit; the
            // actual MSR is never changed.
            actual|0xa00
        }else{actual};
        if value!=actual{log(Info,"mtrr",format_args!("inject index={:#x} value={:#018x}",index,value));}
        Some(value)
    }).unwrap_or_else(|e|mtrr_error(e));
    log(Info,"mtrr",format_args!("snapshot=ok cap={:#x} default_raw={:#x} enabled={} fixed_supported={} fixed_enabled={} wc_supported={} default_type={} variable_count={} valid_count={}",
        snap.cap,snap.default_raw,snap.enabled,snap.cap&(1<<8)!=0,snap.fixed_enabled,snap.cap&(1<<10)!=0,
        snap.default_type,snap.variable_count,snap.valid_count));
    for v in snap.variables(){
        log(Info,"mtrr",format_args!("variable start={:#x} end={:#x} type={}",v.start,v.end,v.kind));
    }
    (Some(snap),digest.value())
}

unsafe fn switch_msr(index:u32)->u64{
    let (lo,hi):(u32,u32);
    asm!("rdmsr",in("ecx")index,out("eax")lo,out("edx")hi,options(nomem,nostack,preserves_flags));
    ((hi as u64)<<32)|lo as u64
}
unsafe fn switch_mtrr_digest(width:u8,supported:bool)->u64{
    let mut digest=pte::Digest::new();
    if supported{
        mtrr::Snapshot::capture(width,|index|{
            let v=switch_msr(index);digest.observe(u64::from(index),v);Some(v)
        }).unwrap_or_else(|_|switchplan_error(switchplan::Error::Changed));
    }
    digest.value()
}
fn executor_error(e:switch_executor::Error)->!{
    log(Error,"executor",format_args!("rejected {:?}",e));
    serial(b"\r\nVEYRA_BOOT_ERROR EXECUTOR\r\n");
    stop()
}
fn switchplan_error(e:switchplan::Error)->!{
    log(Error,"switchplan",format_args!("rejected {:?}",e));
    serial(b"\r\nVEYRA_BOOT_ERROR SWITCHPLAN\r\n");
    stop()
}

fn ramcache_error(e:ramcache::Error)->! {
    log(Error,"ram-cache",format_args!("Rejected RAM cache preflight: {:?}",e));
    if let Some(s)=unsafe { DISPLAY } { s.error("RAM CACHE ERROR"); }
    serial(b"\r\nVEYRA_BOOT_ERROR RAM_CACHE\r\n");
    stop()
}

fn mtrr_error(e:mtrr::Error)->! {
    log(Error,"mtrr",format_args!("Rejected MTRR inventory: {:?}",e));
    serial(b"\r\nVEYRA_BOOT_ERROR MTRR_INVENTORY\r\n");
    stop()
}

fn fbmap_error(e:fbmap::Error)->! {
    log(Error,"fbmap",format_args!("Rejected framebuffer mapping prerequisites: {:?}",e));
    serial(b"\r\nVEYRA_BOOT_ERROR FB_MAPPING\r\n");
    stop()
}

fn audit_error(e:audit::Error)->! {
    log(Error,"audit",format_args!("Rejected raw hierarchy: {:?}",e));
    if let Some(s)=unsafe { DISPLAY } { s.error("PAGING AUDIT ERROR"); }
    serial(b"\r\nVEYRA_BOOT_ERROR RAW_HIERARCHY\r\n");
    stop()
}

fn fresh_error(e:fresh::Error)->! {
    log(Error,"fresh",format_args!("Rejected inactive hierarchy: {:?}",e));
    if let Some(s)=unsafe { DISPLAY } { s.error("INACTIVE PAGING ERROR"); }
    serial(b"\r\nVEYRA_BOOT_ERROR FRESH_HIERARCHY\r\n");
    stop()
}

fn arena_error(e:arena::Error)->! {
    log(Error,"arena",format_args!("Rejected paging arena: {:?}",e));
    if let Some(s)=unsafe { DISPLAY } { s.error("PAGING ARENA ERROR"); }
    serial(b"\r\nVEYRA_BOOT_ERROR PAGING_ARENA\r\n");
    stop()
}

fn pte_error(e:pte::Error)->! {
    log(Error,"pte",format_args!("Rejected fresh entry: {:?}",e));
    if let Some(s)=unsafe { DISPLAY } { s.error("PTE ENCODING ERROR"); }
    serial(b"\r\nVEYRA_BOOT_ERROR PTE_ENCODING\r\n");
    stop()
}

fn protection_error(e:protect::Error)->! {
    log(Error,"protection",format_args!("Rejected image protection plan: {:?}",e));
    if let Some(s)=unsafe { DISPLAY } { s.error("PROTECTION PLAN ERROR"); }
    serial(b"\r\nVEYRA_BOOT_ERROR PROTECTION_PLAN\r\n");
    stop()
}

fn section_error(e:pe::Error)->! {
    log(Error,"pe",format_args!("Rejected PE section inventory: {:?}",e));
    if let Some(s)=unsafe { DISPLAY } { s.error("PE SECTION ERROR"); }
    serial(b"\r\nVEYRA_BOOT_ERROR PE_SECTIONS\r\n");
    stop()
}

fn permission_error(e:paging::PermissionError)->! {
    log(Error,"paging",format_args!("Rejected image permissions: {:?}",e));
    serial(b"\r\nVEYRA_BOOT_ERROR IMAGE_PERMISSION\r\n");
    stop()
}

fn hierarchy_error(e:paging::HierarchyError)->! {
    log(Error,"paging",format_args!("Rejected page table hierarchy: {:?}",e));
    if let Some(s)=unsafe { DISPLAY } { s.error("PAGE HIERARCHY ERROR"); }
    serial(b"VEYRA_BOOT_ERROR TABLE_HIERARCHY\r\n");
    stop()
}

fn table_inventory_error(e:paging::TableError)->! {
    log(Error,"paging",format_args!("Rejected page table inventory: {:?}",e));
    if let Some(s)=unsafe { DISPLAY } { s.error("PAGE TABLE ERROR"); }
    serial(b"VEYRA_BOOT_ERROR TABLE_INVENTORY\r\n");
    stop()
}

fn image_mapping_error(e:paging::IdentityError)->! {
    log(Error,"paging",format_args!("Rejected image identity map: {:?}",e));
    if let Some(s)=unsafe { DISPLAY } { s.error("IMAGE MAPPING ERROR"); }
    serial(b"VEYRA_BOOT_ERROR IMAGE_MAPPING\r\n");
    stop()
}

fn image_error(e:image::Error)->! {
    log(Error,"image",format_args!("Rejected loaded image: {:?}",e));
    if let Some(s)=unsafe { DISPLAY } { s.error("BOOT IMAGE ERROR"); }
    serial(b"VEYRA_BOOT_ERROR BOOT_IMAGE\r\n");
    stop()
}

fn resource_error(e:resources::Error) -> ! {
    log(Error,"resources",format_args!("Rejected resources: {:?}",e));
    if let Some(s)=unsafe { DISPLAY } { s.error("BOOT RESOURCE ERROR"); }
    serial(b"VEYRA_BOOT_ERROR BOOT_RESOURCES\r\n");
    stop()
}

fn kernel_stack_error(e:stack::Error) -> ! {
    log(Error,"stack",format_args!("Rejected stack: {:?}",e));
    if let Some(s)=unsafe { DISPLAY } { s.error("KERNEL STACK ERROR"); }
    serial(b"VEYRA_BOOT_ERROR STACK_ABI\r\n");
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


unsafe fn transition_state()->transition::State{
    let (cr0,cr3,cr4,flags):(u64,u64,u64,u64);
    let cs:u16;
    let (lo,hi):(u32,u32);
    asm!("mov {}, cr0",out(reg) cr0,options(nomem,nostack,preserves_flags));
    asm!("mov {}, cr3",out(reg) cr3,options(nomem,nostack,preserves_flags));
    asm!("mov {}, cr4",out(reg) cr4,options(nomem,nostack,preserves_flags));
    asm!("rdmsr",in("ecx") IA32_EFER_MSR,out("eax") lo,out("edx") hi,options(nomem,nostack,preserves_flags));
    asm!("pushfq","pop {}",out(reg) flags,options(preserves_flags));
    asm!("mov {0:x}, cs",out(reg) cs,options(nomem,nostack,preserves_flags));
    transition::State{cr0,cr3,cr4,efer:(hi as u64)<<32|lo as u64,flags,cs}
}
fn transition_error(e:transition::Error)->!{
    log(Error,"transition",format_args!("rejected {:?}",e));
    serial(b"\r\nVEYRA_BOOT_ERROR TRANSITION_PREFLIGHT\r\n");
    stop()
}


unsafe fn continuity_registers()->continuity::Registers {
    let (mut g,mut i)=([0u8;10],[0u8;10]);
    let (tr,cs,ss):(u16,u16,u16);
    asm!("sgdt [{}]",in(reg)g.as_mut_ptr(),options(nostack,preserves_flags));
    asm!("sidt [{}]",in(reg)i.as_mut_ptr(),options(nostack,preserves_flags));
    asm!("str {0:x}",out(reg)tr,options(nomem,nostack,preserves_flags));
    asm!("mov {0:x}, cs",out(reg)cs,options(nomem,nostack,preserves_flags));
    asm!("mov {0:x}, ss",out(reg)ss,options(nomem,nostack,preserves_flags));
    continuity::Registers{gdt:u64::from_le_bytes(g[2..].try_into().unwrap()),gdtr_limit:u16::from_le_bytes(g[..2].try_into().unwrap()),
        idt:u64::from_le_bytes(i[2..].try_into().unwrap()),idtr_limit:u16::from_le_bytes(i[..2].try_into().unwrap()),tr,cs,ss}
}
fn continuity_error(e:continuity::Error)->! {
    log(Error,"continuity",format_args!("rejected {:?}",e));
    serial(b"\r\nVEYRA_BOOT_ERROR CONTINUITY\r\n");
    stop()
}


fn guard_error(e:guard::Error)->! {
    log(Error,"guard",format_args!("rejected {:?}",e));
    serial(b"\r\nVEYRA_BOOT_ERROR STACK_GUARD_PLAN\r\n");
    stop()
}

fn alternate_error(e:alternate::Error)->!{
    log(Error,"alternate",format_args!("rejected {:?}",e));
    serial(b"\r\nVEYRA_BOOT_ERROR ALTERNATE_STACK\r\n");
    stop()
}

fn recovery_stack_error(e:recovery_stack::Error)->! {
    log(Error,"recovery-stack",format_args!("rejected {:?}",e));
    serial(b"\r\nVEYRA_BOOT_ERROR RECOVERY_STACK\r\n");
    stop()
}

fn recovery_error(e:recovery::Error)->! {
    log(Error,"recovery",format_args!("rejected {:?}",e));
    serial(b"\r\nVEYRA_BOOT_ERROR RECOVERY_SLOT\r\n");
    stop()
}

fn activation_error(e:activation::Error)->! {
    log(Error,"activation",format_args!("rejected {:?}",e));
    serial(b"\r\nVEYRA_BOOT_ERROR ACTIVATION_DECISION\r\n");
    stop()
}

fn trampoline_error(e:trampoline::Error)->! {
    log(Error,"trampoline",format_args!("rejected {:?}",e));
    serial(b"\r\nVEYRA_BOOT_ERROR TRAMPOLINE\r\n");
    stop()
}

unsafe fn topology_msr(index:u32)->u64{
    let (lo,hi):(u32,u32);
    asm!("rdmsr",in("ecx")index,out("eax")lo,out("edx")hi,options(nomem,nostack,preserves_flags));
    (u64::from(hi)<<32)|u64::from(lo)
}
unsafe fn topology_cpu_quiet()->smp::Cpu{
    use core::arch::x86_64::{__cpuid,__cpuid_count};
    let max=__cpuid(0).eax;
    let f=__cpuid(1);
    let base=(f.edx&(1<<9)!=0&&f.edx&(1<<5)!=0).then(||topology_msr(0x1b));
    let x2=if f.ecx&(1<<21)!=0&&base.is_some_and(|v|v&0xc00==0xc00){
        // Architectural x2APIC ID register, readable only in enabled mode.
        u32::try_from(topology_msr(0x802)).ok()
    }else{None};
    let mut c=smp::Cpu{max,ebx:f.ebx,ecx:f.ecx,edx:f.edx,apic_base:base,x2id:x2,
        leaf:0,levels:[smp::Level::default();8],n:0};
    for leaf in [0x1f,0xb]{
        if max<leaf{continue;}
        let first=__cpuid_count(leaf,0);
        if first.ebx&65535==0&&first.ecx&0xff00==0{continue;}
        c.leaf=leaf;
        for i in 0..c.levels.len(){
            let v=__cpuid_count(leaf,i as u32);
            c.levels[i]=smp::Level{eax:v.eax,ebx:v.ebx,ecx:v.ecx,edx:v.edx};
            c.n=i+1;
            if v.ebx&65535==0||v.ecx&0xff00==0{break;}
        }
        break;
    }
    c
}
unsafe fn topology_cpu()->smp::Cpu{
    let c=topology_cpu_quiet();
    log(Info,"cpu-topology",format_args!("cpu max={:#x} ebx1={:#x} ecx1={:#x} edx1={:#x} apic_raw={:#x} apic_read={} x2id={} x2read={} leaf={:#x} levels={}",
        c.max,c.ebx,c.ecx,c.edx,c.apic_base.unwrap_or(0),c.apic_base.is_some(),
        c.x2id.unwrap_or(0),c.x2id.is_some(),c.leaf,c.n));
    for (i,l) in c.levels[..c.n].iter().enumerate(){
        log(Info,"cpu-topology",format_args!("level index={} eax={:#x} ebx={:#x} ecx={:#x} edx={:#x}",i,l.eax,l.ebx,l.ecx,l.edx));
    }
    c
}
