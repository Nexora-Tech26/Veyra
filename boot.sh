#!/bin/bash
set -eu
cargo build --locked --release --target x86_64-unknown-uefi
mkdir -p out
cp target/x86_64-unknown-uefi/release/veyra.efi out/BOOTX64.EFI
img=out/Veyra-Part00001-AMD64.img
rm -f "$img"
truncate -s 16M "$img"
mformat -i "$img" ::
mmd -i "$img" ::EFI ::EFI/BOOT
mcopy -i "$img" out/BOOTX64.EFI ::EFI/BOOT/
iso=out/Veyra-Part00001-AMD64.iso
rm -f "$iso"
xorriso -as mkisofs -V VEYRA -o "$iso" -e boot.img -no-emul-boot -graft-points "boot.img=$img"
(cd out && sha256sum Veyra-Part00001-AMD64.iso > SHA256SUMS)
fw=${OVMF_DIR:-/usr/share/OVMF}
cp "$fw/OVMF_VARS_4M.fd" out/vars.fd
log=out/serial.log
: >"$log"
qemu-system-x86_64 -machine q35 -accel tcg -m 256 -display none -nic none -vga none -no-reboot \
 -drive if=pflash,format=raw,readonly=on,file="$fw/OVMF_CODE_4M.fd" \
 -drive if=pflash,format=raw,file=out/vars.fd -boot order=d -cdrom "$iso" \
 -serial file:"$log" "$@" &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" || true' EXIT
for i in {1..300}; do
 sleep .1
 kill -0 "$pid" || break
 if grep -Eq 'VEYRA_(PANIC|BOOT_ERROR)' "$log"; then break; fi
 if tr -d '\r' <"$log" | grep -Fxq VEYRA_KERNEL_BOOT_OK; then cat "$log"; exit 0; fi
done
cat "$log"
exit 1
