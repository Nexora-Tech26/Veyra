# Build on Linux x86-64
Install rustup and the packages qemu-system-x86, ovmf, xorriso and mtools.
Run `rustup toolchain install 1.88.0 --profile minimal --target x86_64-unknown-uefi`.
Run `./boot.sh` to rebuild and test. Set OVMF_DIR to the directory containing
OVMF_CODE_4M.fd and OVMF_VARS_4M.fd if different from /usr/share/OVMF.
The Rust UEFI target uses rust-lld to link the PE32+ entry point efi_main.
