//! UEFI firmware-facing loader. No firmware services are used after exit.
use crate::{boot, image as loaded, entry, HANDOFF, screen, DISPLAY, serial, out, stop, stack, log, Trace, Error, Info, Warn};
use core::arch::asm;

type Map =
    unsafe extern "efiapi" fn(&mut usize, *mut u64, &mut usize, &mut usize, &mut u32) -> usize;
type HandleProtocol = unsafe extern "efiapi" fn(usize, *const Guid, *mut *const usize) -> usize;
#[repr(C,align(4))]
struct Guid([u8;16]);
const LOADED_IMAGE: Guid = Guid([0xa1,0x31,0x1b,0x5b,0x62,0x95,0xd2,0x11,0x8e,0x3f,0,0xa0,0xc9,0x69,0x72,0x3b]);
type Exit = unsafe extern "efiapi" fn(usize, usize) -> usize;
pub(crate) static mut BUFFER: [u64; boot::CAPACITY / 8] = [0; boot::CAPACITY / 8];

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
    if image == 0 || [56, 152, 232, 320].iter().any(|offset| *services.add(*offset / 8) == 0) {
        serial(b"VEYRA_BOOT_ERROR EFI_SERVICES\r\n");
        stop()
    }
    // EFI_LOADED_IMAGE_PROTOCOL x64, obtained from the live image handle.
    // Copy only scalars, never retain firmware-owned interface pointers.
    let handle: HandleProtocol = core::mem::transmute(*services.add(152/8));
    let mut interface: *const usize = core::ptr::null();
    let status=handle(image,&LOADED_IMAGE,&mut interface);
    if status!=0 || interface.is_null() || !interface.is_aligned() {
        log(Error,"image",format_args!("HandleProtocol failed status={:#x}",status));
        image_error(loaded::Error::Protocol);
    }
    let raw=interface.cast::<u8>();
    let extent=loaded::Image::new(
        raw.add(64).cast::<u64>().read(),raw.add(72).cast::<u64>().read(),
        raw.cast::<u32>().read(),raw.add(80).cast::<u32>().read(),raw.add(84).cast::<u32>().read())
        .unwrap_or_else(|e|image_error(e));
    if !extent.contains(efi_main as *const () as u64,1) ||
       !extent.contains(crate::velix_entry as *const () as u64,1) {
        image_error(loaded::Error::OutsideImage)
    }
    log(Info,"image",format_args!("captured base={:#x} bytes={} code_type=1 data_type=2 protocol=0x1000",extent.base(),extent.bytes()));
    DISPLAY = screen::locate(services);
    // Finish all MP protocol calls before the first GetMemoryMap, including
    // when ExitBootServices later needs a stale-key retry.
    let mut mp_snapshot=capture_mp(services);
    log_mp("capture",&mp_snapshot);
    if cfg!(feature="test-mp-unavailable"){
        log(Info,"mp",format_args!("inject unavailable original_state={}",mp_snapshot.state));
        mp_snapshot=boot::mp::Snapshot::unavailable(boot::mp::ABSENT,boot::mp::NOT_FOUND);
    }
    #[cfg(feature="test-mp-id")]
    if let Some((old,new))=mp_snapshot.test_bsp_id(){
        log(Info,"mp",format_args!("inject bsp_id original={} view={}",old,new));
    }
    log_mp("publish",&mp_snapshot);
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
        let bytes=core::slice::from_raw_parts(core::ptr::addr_of!(BUFFER).cast::<u8>(),size);
        if let Err(e)=extent.check_retained(|base,bytes_n|boot::check_retained_map(bytes,stride,version,base,bytes_n).is_ok()) {
            image_error(e)
        }
        // Isolated CI image: exercise the real firmware's stale-key rejection.
        if cfg!(feature = "test-retry") && attempt == 1 { key ^= 1; }
        let result = exit(image, key);
        if result == 0 {
            asm!("cli", "cld");
            log(Info,"handoff",format_args!("map_preflight=ok entries={} attempt={} checksum={:#010x}",size/stride,attempt,checksum));
            // The retained map storage stays in the image. Encode its real
            // identity address/capacity, but never trust it as a raw pointer.
            let addr = core::ptr::addr_of!(BUFFER) as u64;
            let mut wire = match boot::encode_handoff(size,stride,version,checksum,revision,attempt,addr,boot::CAPACITY,&firmware,&mp_snapshot) {
                Ok(wire) => wire,
                Err(e) => {
                    log(Error,"handoff",format_args!("Cannot encode ABI: {:?}",e));
                    serial(b"VEYRA_BOOT_ERROR HANDOFF_ENCODE\r\n");
                    stop()
                }
            };
            wire[boot::FRAMEBUFFER_OFFSET..boot::IMAGE_OFFSET].copy_from_slice(&screen::Screen::encode_wire(DISPLAY));
            wire[boot::IMAGE_OFFSET..boot::MP_OFFSET].copy_from_slice(&extent.encode());
            if cfg!(feature="test-mp-wire"){ wire[boot::MP_OFFSET+32]^=1; }
            if cfg!(feature="test-image-wire") { wire[boot::IMAGE_OFFSET]^=1; }
            // Negative CI image only: corrupt ABI version after successful exit.
            if cfg!(feature = "test-handoff") { wire[8] ^= 1; }
            // Separate negative image: aligned but incorrect backing address.
            if cfg!(feature = "test-address") { wire[48..56].copy_from_slice(&(addr+8).to_le_bytes()); }
            // Corrupt a firmware revision byte in the isolated CI image.
            if cfg!(feature = "test-firmware") { wire[boot::FIRMWARE_OFFSET] ^= 1; }
            // Corrupt width without updating the checksum in the isolated CI image.
            if cfg!(feature = "test-framebuffer") { wire[boot::FRAMEBUFFER_OFFSET+24] ^= 1; }
            // Publish immutable bytes once, then cross the explicit AMD64 entry
            // ABI using only integer arguments, not Rust aggregates or slices.
            let address = match HANDOFF.publish(wire) {
                Ok(address) => address,
                Err(e) => {
                    log(Error,"entry",format_args!("Cannot publish: {:?}",e));
                    serial(b"VEYRA_BOOT_ERROR ENTRY_PUBLISH\r\n");
                    stop()
                }
            };
            log(Info,"entry",format_args!("published addr={:#x} bytes={} version={}",address,boot::HANDOFF_SIZE,entry::ABI));
            let entry_address = if cfg!(feature="test-entry") { address+16 } else { address };
            let entry_size = if cfg!(feature="test-entry-size") { boot::HANDOFF_SIZE as u64-1 } else { boot::HANDOFF_SIZE as u64 };
            // The final firmware map must cover the whole dedicated stack.
            // No arbitrary address is accepted as the new RSP.
            let bounds=stack::bounds().unwrap_or_else(|e| stack_error(e));
            let final_map=core::slice::from_raw_parts(core::ptr::addr_of!(BUFFER).cast::<u8>(),size);
            if boot::map_checksum(final_map)!=checksum
                || boot::check_retained_map(final_map,stride,version,bounds.base,stack::BYTES).is_err() {
                stack_error(stack::Error::Range)
            }
            let old=stack::rsp();
            let top=if cfg!(feature="test-stack") { bounds.top-8 } else { bounds.top };
            if let Err(e)=bounds.check_switch(old,top) { stack_error(e) }
            stack::init_guard();
            #[cfg(feature="test-stack-guard")]
            stack::corrupt_guard();
            log(Info,"stack",format_args!("switch firmware_rsp={:#x} base={:#x} top={:#x} bytes={} guard_bytes={} owner=image-static",old,bounds.base,bounds.top,stack::BYTES,stack::GUARD_BYTES));
            stack::switch(top,entry_address,entry_size,entry::ABI);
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


fn stack_error(e:stack::Error) -> ! {
    log(Error,"stack",format_args!("Rejected stack: {:?}",e));
    if let Some(s)=unsafe { DISPLAY } { s.error("KERNEL STACK ERROR"); }
    serial(b"VEYRA_BOOT_ERROR STACK_ABI\r\n");
    stop()
}

fn image_error(e:loaded::Error)->! {
    log(Error,"image",format_args!("Rejected loaded image: {:?}",e));
    serial(b"VEYRA_BOOT_ERROR BOOT_IMAGE\r\n");
    stop()
}

// PI MP Services GUID and function slots, verified against EDK II's
// MdePkg/Include/Protocol/MpService.h. No dispatch or AP-control function
// is invoked; no firmware-owned pointers cross the handoff.
const MP_SERVICES:Guid=Guid([0x05,0xa6,0xdd,0x3f,0x6e,0xa7,0x46,0x4f,0xad,0x29,0x12,0xf4,0x53,0x1b,0x3d,0x08]);
type LocateMp=unsafe extern "efiapi" fn(*const Guid,usize,*mut *const usize)->usize;
type MpCount=unsafe extern "efiapi" fn(*const usize,*mut usize,*mut usize)->usize;
type MpInfo=unsafe extern "efiapi" fn(*const usize,usize,*mut u64)->usize;
type MpWho=unsafe extern "efiapi" fn(*const usize,*mut usize)->usize;
unsafe fn capture_mp(services:*const usize)->boot::mp::Snapshot{
    use boot::mp::*;
    let locate:LocateMp=core::mem::transmute(*services.add(320/8));
    let mut p=core::ptr::null();
    let status=locate(&MP_SERVICES,0,&mut p);
    if status!=0{return Snapshot::unavailable(ABSENT,status as u64);}
    if p.is_null()||!p.is_aligned()||[0usize,1,6].iter().any(|&i|*p.add(i)==0){return Snapshot::unavailable(MALFORMED,0);}
    let count:MpCount=core::mem::transmute(*p);
    let info:MpInfo=core::mem::transmute(*p.add(1));
    let who:MpWho=core::mem::transmute(*p.add(6));
    Snapshot::collect(||{
        let(mut n,mut en)=(0,0);let r=count(p,&mut n,&mut en);
        if r==0{Ok((n,en))}else{Err(r as u64)}
    },||{
        let mut i=usize::MAX;let r=who(p,&mut i);
        if r==0{Ok(i)}else{Err(r as u64)}
    },|i|{
        // 48-byte aligned buffer includes the newer extended-info union;
        // query legacy index (no extended flag), retain only ID/status.
        let mut raw=[0u64;6];let r=info(p,i,raw.as_mut_ptr());
        if r==0{Ok(Processor{id:raw[0],flags:raw[1] as u32})}else{Err(r as u64)}
    })
}
fn log_mp(phase:&str,s:&boot::mp::Snapshot){
    let receipt=s.encode().map(|w|u32::from_le_bytes(w[boot::mp::CHECKSUM..boot::mp::CHECKSUM+4].try_into().unwrap())).unwrap_or(0);
    log(Info,"mp",format_args!("{} state={} status={:#x} total={} enabled={} who={} bytes={} checksum={:#010x}",
        phase,s.state,s.status,s.total,s.enabled,s.who,boot::mp::BYTES,receipt));
    for (i,p) in s.records().iter().enumerate(){
        log(Info,"mp",format_args!("{} index={} id={} flags={:#x}",phase,i,p.id,p.flags));
    }
}
