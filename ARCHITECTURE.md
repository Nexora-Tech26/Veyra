# AMD64 startup
OVMF loads EFI/BOOT/BOOTX64.EFI. The no_std image combines the boot stub and kernel.
The stub obtains the UEFI memory map, retries ExitBootServices with a new key
up to three times, then disables interrupts and transfers control to kernel().
The kernel uses polling on the 16550 COM1 UART at 115200 baud and halts.
The firmware stack and page tables are still in use.
