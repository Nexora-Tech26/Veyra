# Veyra
Part 00001 boots an independent AMD64 kernel in QEMU using 64-bit UEFI.
Run `./boot.sh` from this directory after following BUILD.md.
The kernel writes one line to COM1 and halts. A blank graphics display is expected.
Download the Veyra-Part00001-AMD64 artifact from GitHub Actions and extract it. Attach the ISO as a virtual DVD in an AMD64 UEFI VM with Secure Boot off and COM1 connected to a terminal. This is a boot test, not an installer.
