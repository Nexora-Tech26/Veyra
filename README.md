# Veyra • Part 00005
An experimental Rust kernel for 64-bit AMD64 UEFI. Download the Veyra-Part00005-AMD64 artifact from Actions, unzip it and mount the ISO as a virtual DVD. Use UEFI, Secure Boot off, 256 MiB RAM and an enabled standard VGA adapter in QEMU.

The kernel displays the CPU vendor, conventional free memory at handoff and screen size. BOOT TEST COMPLETE stays on screen as the CPU halts. There is no shell or installer yet. For a local test see BUILD.md.
Part 00005 introduces BootInfo v1 and reports the number of UEFI memory descriptors on screen.
Part 00005 emits [LEVEL] [source] messages on COM1 at 115200 baud, 8N1. The Actions archive includes serial.log. The screen remains a summary.
Part 00005 adds a fatal diagnostics screen. The default ISO boots normally. Fault injection is restricted to separate test builds.
