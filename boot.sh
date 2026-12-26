#!/bin/bash
set -eu
export TZ=UTC SOURCE_DATE_EPOCH=1767225600
export CARGO_TARGET_DIR=target
cargo build --locked --release --target x86_64-unknown-uefi
mkdir -p out
cp target/x86_64-unknown-uefi/release/veyra.efi out/BOOTX64.EFI
objdump -h -p out/BOOTX64.EFI >out/layout.txt
grep -q 'pei-x86-64' out/layout.txt
grep -q 'EFI application' out/layout.txt
for section in .text .data .rdata .reloc; do grep -Fq "$section " out/layout.txt; done
img=out/Veyra-Part00004-AMD64.img
rm -f "$img"
truncate -s 16M "$img"
mformat -N 00000004 -i "$img" ::
mmd -i "$img" ::EFI ::EFI/BOOT
mcopy -i "$img" out/BOOTX64.EFI ::EFI/BOOT/
iso=out/Veyra-Part00004-AMD64.iso
rm -f "$iso"
touch -d "@$SOURCE_DATE_EPOCH" "$img" out/BOOTX64.EFI
xorriso -as mkisofs --modification-date=2026010100000000 --set_all_file_dates 2026010100000000 -V VEYRA -o "$iso" -e boot.img -no-emul-boot -graft-points "boot.img=$img" "EFI/BOOT/BOOTX64.EFI=out/BOOTX64.EFI"
(cd out && sha256sum Veyra-Part00004-AMD64.iso > SHA256SUMS)
if [[ "${1:-}" == --build-only ]]; then exit 0; fi
fw=${OVMF_DIR:-/usr/share/OVMF}
cp "$fw/OVMF_VARS_4M.fd" out/vars.fd
log=out/serial.log
: >"$log"
rm -f out/monitor out/screen.png out/screen.ppm
mkfifo out/monitor
exec 3<>out/monitor
rm out/monitor
qemu-system-x86_64 -machine q35 -accel tcg -m 256 -display none -nic none -vga std -monitor stdio -no-reboot \
 -drive if=pflash,format=raw,readonly=on,file="$fw/OVMF_CODE_4M.fd" \
 -drive if=pflash,format=raw,file=out/vars.fd -boot order=d -cdrom "$iso" \
 -serial file:"$log" "$@" <&3 >out/monitor.log &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" || true' EXIT
for i in {1..300}; do
 sleep .1
 kill -0 "$pid" || break
 if grep -Eq 'VEYRA_(PANIC|BOOT_ERROR)' "$log"; then break; fi
 if tr -d '\r' <"$log" | grep -Fxq VEYRA_KERNEL_BOOT_OK; then cat "$log"; echo "screendump out/screen.ppm" >&3; sleep 1; python3 verify.py; exit 0; fi
done
cat "$log"
exit 1
