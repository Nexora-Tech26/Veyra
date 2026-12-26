Only QEMU q35 AMD64 TCG with OVMF and COM1 tested. ARM64 planned. UEFI only, no 32-bit targets.
Part 00002: QEMU standard VGA, GOP RGB/BGR 32-bit pixels, 320x200 minimum. Other modes fall back to serial.
Part 00007: QEMU OVMF tested with BGRX. RGBX, RGB565 and 10-bit channels tested in memory only. Unsupported masks and BLT-only modes use serial output.
