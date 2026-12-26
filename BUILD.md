# Build on Linux x86-64
Install rustup and the packages qemu-system-x86, ovmf, xorriso and mtools.
Run `rustup toolchain install 1.88.0 --profile minimal --target x86_64-unknown-uefi`.
Run `./boot.sh` to rebuild and test. Set OVMF_DIR to the directory containing
OVMF_CODE_4M.fd and OVMF_VARS_4M.fd if different from /usr/share/OVMF.
The Rust UEFI target uses rust-lld to link the PE32+ entry point efi_main.

Part 00002 also requires binutils and python3-pil. Run ./boot.sh --build-only for the ISO alone. Use a clean build directory for comparisons. The pinned Rust version, zero PE timestamp, fixed FAT serial, SOURCE_DATE_EPOCH and normalized ISO dates enable repeated builds with the same tool versions. See out/layout.txt for PE sections and alignment.
