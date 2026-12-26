# Veyra • Part 00002
An experimental Rust kernel for 64-bit AMD64 UEFI. Download the Veyra-Part00002-AMD64 artifact from Actions, unzip it and mount the ISO as a virtual DVD. Use UEFI, Secure Boot off, 256 MiB RAM and an enabled standard VGA adapter in QEMU.

The kernel displays the CPU vendor, conventional free memory at handoff and screen size. BOOT TEST COMPLETE stays on screen as the CPU halts. There is no shell or installer yet. For a local test see BUILD.md.
