# AMD64 startup
OVMF loads EFI/BOOT/BOOTX64.EFI. The no_std image combines the boot stub and kernel.
The stub obtains the UEFI memory map, retries ExitBootServices with a new key
up to three times, then disables interrupts and transfers control to kernel().
The kernel uses polling on the 16550 COM1 UART at 115200 baud and halts.
The firmware stack and page tables are still in use.
Part 00002 locates GOP before the memory map snapshot and copies only the framebuffer geometry, pitch, pixel order and address. The kernel writes directly after ExitBootServices. It uses no firmware calls to draw.
BootInfo v1 is an internal Rust interface within one EFI binary. After ExitBootServices, the kernel borrows the final map from a static 128 KiB buffer and receives a copy of the validated GOP screen if available. Only conventional memory contributes to free MiB. No allocator yet.
The synchronous COM1 writer starts at EFI entry. Each byte has a bounded wait. The current single-core boot path uses the Trace threshold. No concurrent log serialization yet.
Early IDT uses the existing code selector after firmware exit. Only #BP and #UD are populated. Interrupts stay masked. Entry stubs pass the saved RIP and vector to a non-returning Win64 handler. Rust panics include source location when available.
The kernel sorts 16-bit indices into the final descriptor buffer, then checks overlaps in one pass. Adjacent conventional regions count as a single run for diagnostics. Runtime-marked conventional pages are excluded. Unknown types stay reserved. This summary does not authorize allocations. GetMemoryMap failures report the required buffer size and only stale key errors trigger handoff retries.
GOP uses the active mode. RGBX and BGRX have four bytes per pixel. BitMask requires non-overlapping contiguous channels with complete 16 or 32 bit coverage including reserved bits. The renderer writes zero to reserved bits, clips against visible dimensions and addresses each row by pitch.
The 5x7 renderer advances 6 scaled pixels horizontally and 9 vertically. Each unsupported Unicode scalar occupies one fallback cell. The formatter handles CR, LF and four-column tabs without allocation. Panic reason and location fields each have two rows.
