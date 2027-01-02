#!/bin/bash
set -eu
export TZ=UTC SOURCE_DATE_EPOCH=1767225600
export CARGO_TARGET_DIR=target
mode=normal
features=()
marker=VEYRA_KERNEL_BOOT_OK
case "${1:-}" in
 --test-recovery-stack-guard) mode=recovery-stack-guard; features=(--features test-recovery-stack-guard); shift;;
 --test-recovery-stack-top) mode=recovery-stack-top; features=(--features test-recovery-stack-top); shift;;
 --test-recovery-stack-canary) mode=recovery-stack-canary; features=(--features test-recovery-stack-canary); shift;;
 --test-recovery-geometry) mode=recovery-geometry; features=(--features test-recovery-geometry); shift;;
 --test-executor-layout) mode=executor-layout; features=(--features test-executor-layout); shift;;
 --test-executor-map) mode=executor-map; features=(--features test-executor-map); shift;;
 --test-executor-byte) mode=executor-byte; features=(--features test-executor-byte); shift;;
 --test-switchplan-stale) mode=switchplan-stale; features=(--features test-switchplan-stale); shift;;
 --test-switchplan-policy) mode=switchplan-policy; features=(--features test-switchplan-policy); shift;;
 --test-switchplan-inherited) mode=switchplan-inherited; features=(--features test-switchplan-inherited); shift;;
 --test-alternate-top) mode=alternate-top; features=(--features test-alternate-top); shift;;
 --test-alternate-observation) mode=alternate-observation; features=(--features test-alternate-observation); shift;;
 --test-recovery-map) mode=recovery-map; features=(--features test-recovery-map); shift;;
 --test-recovery-checksum) mode=recovery-checksum; features=(--features test-recovery-checksum); shift;;
 --test-recovery-padding) mode=recovery-padding; features=(--features test-recovery-padding); shift;;
 --test-activation-checksum) mode=activation-checksum; features=(--features test-activation-checksum); shift;;
 --test-activation-stale) mode=activation-stale; features=(--features test-activation-stale); shift;;
 --test-activation-arena) mode=activation-arena; features=(--features test-activation-arena); shift;;
 --test-mp-unavailable) mode=mp-unavailable; features=(--features test-mp-unavailable); shift;;
 --test-mp-id) mode=mp-id; features=(--features test-mp-id); shift;;
 --test-mp-wire) mode=mp-wire; features=(--features test-mp-wire); shift;;
 --test-topology-id) mode=topology-id; features=(--features test-topology-id); shift;;
 --test-topology-possible) mode=topology-possible; features=(--features test-topology-possible); shift;;
 --test-trampoline-record) mode=trampoline-record; features=(--features test-trampoline-record); shift;;
 --test-trampoline-observation) mode=trampoline-observation; features=(--features test-trampoline-observation); shift;;
 --test-guard-remap) mode=guard-remap; features=(--features test-guard-remap); shift;;
 --test-guard-neighbor) mode=guard-neighbor; features=(--features test-guard-neighbor); shift;;
 --test-continuity-page) mode=continuity-page; features=(--features test-continuity-page); shift;;
 --test-continuity-gate) mode=continuity-gate; features=(--features test-continuity-gate); shift;;
 --test-transition-pge) mode=transition-pge; features=(--features test-transition-pge); shift;;
 --test-transition-pcid) mode=transition-pcid; features=(--features test-transition-pcid); shift;;
 --test-ram-cache-alias) mode=ram-cache-alias; features=(--features test-ram-cache-alias); shift;;
 --test-cache-alias) mode=cache-alias; features=(--features test-cache-alias); shift;;
 --test-combined-cache) mode=combined-cache; features=(--features test-combined-cache); shift;;
 --test-combined-missing) mode=combined-missing; features=(--features test-combined-missing); shift;;
 --test-device-flags) mode=device-flags; features=(--features test-device-flags); shift;;
 --test-device-cache) mode=device-cache; features=(--features test-device-cache); shift;;
 --test-mtrr-default) mode=mtrr-default; features=(--features test-mtrr-default); shift;;
 --test-mtrr-mask) mode=mtrr-mask; features=(--features test-mtrr-mask); shift;;
 --test-fbmap-overlap) mode=fbmap-overlap; features=(--features test-fbmap-overlap); shift;;
 --test-fbmap-alias) mode=fbmap-alias; features=(--features test-fbmap-alias); shift;;
 --test-audit-extra) mode=audit-extra; features=(--features test-audit-extra); shift;;
 --test-audit-orphan) mode=audit-orphan; features=(--features test-audit-orphan); shift;;
 --test-fresh-capacity) mode=fresh-capacity; features=(--features test-fresh-capacity); shift;;
 --test-fresh-alias) mode=fresh-alias; features=(--features test-fresh-alias); shift;;
 --test-arena-alias) mode=arena-alias; features=(--features test-arena-alias); shift;;
 --test-arena-dirty) mode=arena-dirty; features=(--features test-arena-dirty); shift;;
 --test-pte-width) mode=pte-width; features=(--features test-pte-width); shift;;
 --test-pte-link) mode=pte-link; features=(--features test-pte-link); shift;;
 --test-protection-hole) mode=protection-hole; features=(--features test-protection-hole); shift;;
 --test-protection-role) mode=protection-role; features=(--features test-protection-role); shift;;
 --test-section-overlap) mode=section-overlap; features=(--features test-section-overlap); shift;;
 --test-section-resource) mode=section-resource; features=(--features test-section-resource); shift;;
 --test-permission-code) mode=permission-code; features=(--features test-permission-code); shift;;
 --test-permission-stack) mode=permission-stack; features=(--features test-permission-stack); shift;;
 --test-hierarchy-link) mode=hierarchy-link; features=(--features test-hierarchy-link); shift;;
 --test-hierarchy-free) mode=hierarchy-free; features=(--features test-hierarchy-free); shift;;
 --test-table-ownership) mode=table-ownership; features=(--features test-table-ownership); shift;;
 --test-table-free) mode=table-free; features=(--features test-table-free); shift;;
 --test-image-map-missing) mode=image-map-missing; features=(--features test-image-map-missing); shift;;
 --test-image-map-alias) mode=image-map-alias; features=(--features test-image-map-alias); shift;;
 --test-image-wire) mode=image-wire; features=(--features test-image-wire); shift;;
 --test-image-free) mode=image-free; features=(--features test-image-free); shift;;
 --test-reservation-free) mode=reservation-free; features=(--features test-reservation-free); shift;;
 --test-resource-overlap) mode=resource-overlap; features=(--features test-resource-overlap); shift;;
 --test-resource-free) mode=resource-free; features=(--features test-resource-free); shift;;
 --test-stack) mode=stack; features=(--features test-stack); shift;;
 --test-stack-guard) mode=stack-guard; features=(--features test-stack-guard); shift;;
 --test-entry) mode=entry; features=(--features test-entry); shift;;
 --test-entry-size) mode=entry-size; features=(--features test-entry-size); shift;;
 --test-framebuffer) mode=framebuffer; features=(--features test-framebuffer); shift;;
 --test-firmware) mode=firmware; features=(--features test-firmware); shift;;
 --test-address) mode=address; features=(--features test-address); shift;;
 --test-handoff) mode=handoff; features=(--features test-handoff); shift;;
 --test-retry) mode=retry; features=(--features test-retry); shift;;
 --test-panic) mode=panic; marker=VEYRA_PANIC; features=(--features test-panic); shift;;
 --test-ud) mode=ud; marker=VEYRA_EXCEPTION; features=(--features test-ud); shift;;
 --test-bp) mode=bp; marker=VEYRA_EXCEPTION; features=(--features test-bp); shift;;
esac
if [[ $mode != normal ]]; then export CARGO_TARGET_DIR=target/$mode; fi
cargo build "${features[@]}" --locked --release --target x86_64-unknown-uefi
root=$PWD
if [[ $mode != normal ]]; then
    work=$(mktemp -d)
    cd "$work"
    trap 'rm -rf "$work"' EXIT
fi
mkdir -p out
cp "$root/$CARGO_TARGET_DIR"/x86_64-unknown-uefi/release/veyra.efi out/BOOTX64.EFI
objdump -h -p out/BOOTX64.EFI >out/layout.txt
grep -q 'pei-x86-64' out/layout.txt
grep -q 'EFI application' out/layout.txt
for section in .text .data .rdata .reloc; do grep -Fq "$section " out/layout.txt; done
img=out/Veyra-Part00087-AMD64.img
rm -f "$img"
truncate -s 16M "$img"
mformat -N 8 -i "$img" ::
mmd -i "$img" ::EFI ::EFI/BOOT
mcopy -i "$img" out/BOOTX64.EFI ::EFI/BOOT/
iso=out/Veyra-Part00087-AMD64.iso
rm -f "$iso"
touch -d "@$SOURCE_DATE_EPOCH" "$img" out/BOOTX64.EFI
xorriso -as mkisofs --modification-date=2026010100000000 --set_all_file_dates 2026010100000000 -V VEYRA -o "$iso" -e boot.img -no-emul-boot -graft-points "boot.img=$img" "EFI/BOOT/BOOTX64.EFI=out/BOOTX64.EFI"
(cd out && sha256sum Veyra-Part00087-AMD64.iso > SHA256SUMS)
# Verify the published ISO, not only the staging files.
(
    cd out
    sha256sum -c SHA256SUMS
)
verify_dir=$(mktemp -d)
(
    trap 'rm -rf "$verify_dir"' EXIT
    xorriso -indev "$iso" -report_el_torito plain >out/iso-verification.txt 2>&1
    grep -Eq 'El Torito boot img.*UEFI.* y ' out/iso-verification.txt
    xorriso -osirrox on -indev "$iso" -extract /EFI/BOOT/BOOTX64.EFI "$verify_dir/BOOTX64.EFI"
    xorriso -osirrox on -indev "$iso" -extract /boot.img "$verify_dir/boot.img"
    cmp out/BOOTX64.EFI "$verify_dir/BOOTX64.EFI"
    mcopy -i "$verify_dir/boot.img" ::EFI/BOOT/BOOTX64.EFI "$verify_dir/fat.efi"
    cmp out/BOOTX64.EFI "$verify_dir/fat.efi"
)
echo "ISO payload and SHA256 verified" >>out/iso-verification.txt
if [[ "${1:-}" == --build-only ]]; then exit 0; fi
fw=${OVMF_DIR:-/usr/share/OVMF}
cp "$fw/OVMF_VARS_4M.fd" out/vars.fd
log=out/serial.log
: >"$log"
rm -f out/monitor out/screen.png out/screen.ppm
mkfifo out/monitor
exec 3<>out/monitor
rm out/monitor
board_args=()
if [[ "${RAM_MIB:-256}" == 384 ]]; then
    board_args=(-smbios type=2,manufacturer=VelixLab,product=TestBoard,version=RevB -smbios type=17,speed=3200 -smbios type=4,manufacturer=VelixLab,version=TestCPU)
fi
qemu-system-x86_64 "${board_args[@]}" -machine q35 -smp "${VCPUS:-1}" -accel tcg -m "${RAM_MIB:-256}" -display none -nic none -vga std -monitor stdio -no-reboot \
 -drive if=pflash,format=raw,readonly=on,file="$fw/OVMF_CODE_4M.fd" \
 -drive if=pflash,format=raw,file=out/vars.fd -boot order=d -cdrom "$iso" \
 -serial file:"$log" "$@" <&3 >out/monitor.log &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" || true; if [[ $mode != normal ]]; then rm -rf "$work"; fi' EXIT
for i in {1..300}; do
 sleep .1
 kill -0 "$pid" || break
 snapshot=$(tr -d "\r" <"$log")
 if [[ $mode == handoff || $mode == address || $mode == firmware || $mode == framebuffer || $mode == mp-wire ]] && grep -Fxq 'VEYRA_BOOT_ERROR HANDOFF_ABI' <<<"$snapshot"; then
    cat "$log"
    expected=Protocol
    if [[ $mode == address ]]; then expected=Range; fi
    if [[ $mode == firmware || $mode == mp-wire ]]; then expected=Integrity; fi
    if [[ $mode == mp-wire ]]; then
        grep -Fq "[mp] publish state=1" "$log"
        if grep -Fq "[mp] decoded" "$log"; then exit 1; fi
    fi
    if [[ $mode == framebuffer ]]; then
        grep -Fq "[ERROR] [handoff] Rejected framebuffer: Integrity" "$log"
    else
        grep -Fq "[ERROR] [handoff] Rejected ABI: $expected" "$log"
    fi
    grep -Fq 'map_preflight=ok' "$log"
    if grep -Eq 'VEYRA_(KERNEL_BOOT_OK|PART00087_READY|BOOTINFO_V2_OK|NESTED_FAULT|PANIC|EXCEPTION)|\[progress\]' "$log"; then exit 1; fi
    mkdir -p "$root/out"
    cp "$log" "$root/out/$mode-rejected.log"
    exit 0
 fi
 if [[ $mode == entry || $mode == entry-size ]] && grep -Fxq 'VEYRA_BOOT_ERROR ENTRY_ABI' <<<"$snapshot"; then
    cat "$log"
    expected=Range
    if [[ $mode == entry-size ]]; then expected=Layout; fi
    grep -Fq "[ERROR] [entry] Rejected entry: $expected" "$log"
    grep -Fq 'map_preflight=ok' "$log"
    grep -Fq '[entry] published addr=' "$log"
    if grep -Eq 'VEYRA_(KERNEL_BOOT_OK|PART00087_READY|BOOTINFO_V2_OK|NESTED_FAULT|PANIC|EXCEPTION)|\[progress\]|entry_wire=ok' "$log"; then exit 1; fi
    mkdir -p "$root/out"
    cp "$log" "$root/out/$mode-rejected.log"
    exit 0
 fi
 if [[ $mode == stack || $mode == stack-guard ]] && grep -Fxq 'VEYRA_BOOT_ERROR STACK_ABI' <<<"$snapshot"; then
    cat "$log"
    expected=Alignment
    if [[ $mode == stack-guard ]]; then
        expected=Guard
        grep -Fq '[stack] switch firmware_rsp=' "$log"
    else
        if grep -Fq '[stack] switch firmware_rsp=' "$log"; then exit 1; fi
    fi
    grep -Fq "[ERROR] [stack] Rejected stack: $expected" "$log"
    grep -Fq 'map_preflight=ok' "$log"
    if grep -Eq 'VEYRA_(KERNEL_BOOT_OK|PART00087_READY|BOOTINFO_V2_OK|NESTED_FAULT|PANIC|EXCEPTION)|\[progress\]|entry_wire=ok' "$log"; then exit 1; fi
    mkdir -p "$root/out"
    cp "$log" "$root/out/$mode-rejected.log"
    exit 0
 fi
 if [[ $mode == resource-overlap || $mode == resource-free ]] && grep -Fxq 'VEYRA_BOOT_ERROR BOOT_RESOURCES' <<<"$snapshot"; then
    cat "$log"
    grep -Fq 'map_preflight=ok' "$log"
    if [[ $mode == resource-overlap ]]; then
        grep -Fq '[ERROR] [resources] Rejected resources: Overlap(Stack, Heap)' "$log"
        if grep -Eq '\[progress\]|retention=ok' "$log"; then exit 1; fi
    else
        grep -Fq '[resources] retention=ok regions=11' "$log"
        grep -Fq '[ERROR] [resources] Rejected resources: FreeOverlap(Stack)' "$log"
    fi
    if grep -Eq 'VEYRA_(KERNEL_BOOT_OK|PART00087_READY|BOOTINFO_V2_OK|NESTED_FAULT|PANIC|EXCEPTION)|\[pmm\] allocated=|\[heap\] capacity=|free_plan=ok' "$log"; then exit 1; fi
    mkdir -p "$root/out"
    cp "$log" "$root/out/$mode-rejected.log"
    exit 0
 fi
 if [[ $mode == reservation-free ]] && grep -Fxq 'VEYRA_BOOT_ERROR BOOT_RESOURCES' <<<"$snapshot"; then
    cat "$log"
    grep -Fq '[resources] retention=ok regions=11' "$log"
    grep -Fq '[reservations] merged=' "$log"
    grep -Eq '\[ERROR\] \[resources\] Rejected resources: ReservedPage\([0-9]+\)' "$log"
    if grep -Eq 'VEYRA_(KERNEL_BOOT_OK|PART00087_READY|BOOTINFO_V2_OK|NESTED_FAULT|PANIC|EXCEPTION)|\[pmm\] allocated=|\[heap\] capacity=|free_plan=ok' "$log"; then exit 1; fi
    mkdir -p "$root/out"
    cp "$log" "$root/out/$mode-rejected.log"
    exit 0
 fi
 if [[ $mode == image-wire || $mode == image-free ]] && grep -Fxq 'VEYRA_BOOT_ERROR BOOT_IMAGE' <<<"$snapshot"; then
    cat "$log"
    grep -Fq '[image] captured base=' "$log"
    grep -Fq 'map_preflight=ok' "$log"
    if [[ $mode == image-wire ]]; then
        grep -Fq '[ERROR] [image] Rejected loaded image: Integrity' "$log"
        if grep -Eq '\[progress\]|\[image\] validated' "$log"; then exit 1; fi
    else
        grep -Fq '[image] validated base=' "$log"
        grep -Fq '[ERROR] [image] Rejected loaded image: FreeOverlap' "$log"
    fi
    if grep -Eq 'VEYRA_(KERNEL_BOOT_OK|PART00087_READY|BOOTINFO_V2_OK|NESTED_FAULT|PANIC|EXCEPTION)|\[pmm\] allocated=|\[heap\] capacity=|free_plan=ok' "$log"; then exit 1; fi
    mkdir -p "$root/out"
    cp "$log" "$root/out/$mode-rejected.log"
    exit 0
 fi
 if [[ $mode == image-map-missing || $mode == image-map-alias ]] && grep -Fxq 'VEYRA_BOOT_ERROR IMAGE_MAPPING' <<<"$snapshot"; then
    cat "$log"
    grep -Fq '[image] free_plan=ok' "$log"
    grep -Fq '[stack] identity_pages=64/64' "$log"
    if grep -Eq 'VEYRA_(KERNEL_BOOT_OK|PART00087_READY|BOOTINFO_V2_OK|NESTED_FAULT|PANIC|EXCEPTION)|\[pmm\] regions=|\[pmm\] allocated=|\[heap\] capacity=|\[paging\] image start=' "$log"; then exit 1; fi
    # Failing page must be the very last page of the real loaded image.
    python3 - "$mode" "$log" <<'PYTEST'
import re,sys
from pathlib import Path
mode,path=sys.argv[1:]
log=Path(path).read_text()
m=re.search(r"\[image\] validated base=(0x[0-9a-f]+) end=(0x[0-9a-f]+) page_end=(0x[0-9a-f]+)",log)
assert m
base,last=int(m[1],16),int(m[3],16)-4096
assert last>base
if mode=="image-map-missing":
    assert f"[ERROR] [paging] Rejected image identity map: Unmapped({last})" in log
else:
    assert f"[ERROR] [paging] Rejected image identity map: Alias {{ va: {last}, pa: {last-4096} }}" in log
PYTEST
    mkdir -p "$root/out"
    cp "$log" "$root/out/$mode-rejected.log"
    exit 0
 fi
 if [[ $mode == table-ownership || $mode == table-free ]] && grep -Fxq 'VEYRA_BOOT_ERROR TABLE_INVENTORY' <<<"$snapshot"; then
    cat "$log"
    grep -Fq '[stack] identity_pages=64/64' "$log"
    if grep -Eq 'VEYRA_(KERNEL_BOOT_OK|PART00087_READY|BOOTINFO_V2_OK|NESTED_FAULT|PANIC|EXCEPTION)|\[pmm\] regions=|\[pmm\] allocated=|\[heap\] capacity=|table_free_plan=ok' "$log"; then exit 1; fi
    python3 - "$mode" "$log" <<'PYTEST'
import re,sys
from pathlib import Path
mode,path=sys.argv[1:]
log=Path(path).read_text()
m=re.search(r"CR3=(0x[0-9a-f]+)",log)
assert m
root=int(m[1],16)&0x000f_ffff_ffff_f000
if mode=="table-ownership":
    assert f"[ERROR] [paging] Rejected page table inventory: Unowned {{ frame: {root}, kind: 7 }}" in log
    assert "[paging] table_inventory root=" not in log
else:
    assert f"[paging] table_inventory root={root:#x}" in log
    assert f"[ERROR] [paging] Rejected page table inventory: FreeOverlap({root})" in log
PYTEST
    mkdir -p "$root/out"
    cp "$log" "$root/out/$mode-rejected.log"
    exit 0
 fi
 if [[ $mode == hierarchy-link || $mode == hierarchy-free ]] && grep -Fxq 'VEYRA_BOOT_ERROR TABLE_HIERARCHY' <<<"$snapshot"; then
    cat "$log"
    grep -Fq '[paging] table_free_plan=ok' "$log"
    if grep -Eq 'VEYRA_(KERNEL_BOOT_OK|PART00087_READY|BOOTINFO_V2_OK|NESTED_FAULT|PANIC|EXCEPTION)|\[pmm\] regions=|\[pmm\] allocated=|\[heap\] capacity=|hierarchy_free_plan=ok' "$log"; then exit 1; fi
    python3 - "$mode" "$log" <<'PYTEST'
import re,sys
from pathlib import Path
mode,path=sys.argv[1:]
log=Path(path).read_text()
m=re.search(r"CR3=(0x[0-9a-f]+)",log)
assert m
root=int(m[1],16)&0x000f_ffff_ffff_f000
if mode=="hierarchy-link":
    levels=int(re.search(r"\[paging\] image .* levels=([45])",log)[1])
    assert f"[ERROR] [paging] Rejected page table hierarchy: InvalidEntry {{ table: {root}, index: 511, level: {levels} }}" in log
    assert "[paging] hierarchy root=" not in log
else:
    image={int(x,16) for x in re.findall(r"\[paging\] table_frame base=(0x[0-9a-f]+)",log)}
    full={int(x,16) for x in re.findall(r"\[paging\] hierarchy_frame base=(0x[0-9a-f]+)",log)}
    assert image<full
    extra=min(full-image)
    assert f"[ERROR] [paging] Rejected page table hierarchy: Table(FreeOverlap({extra}))" in log
PYTEST
    mkdir -p "$root/out"
    cp "$log" "$root/out/$mode-rejected.log"
    exit 0
 fi
 if [[ $mode == permission-code || $mode == permission-stack ]] && grep -Fxq 'VEYRA_BOOT_ERROR IMAGE_PERMISSION' <<<"$snapshot"; then
    cat "$log"
    grep -Fq '[paging] hierarchy_free_plan=ok' "$log"
    if grep -Eq 'VEYRA_(KERNEL_BOOT_OK|PART00087_READY|BOOTINFO_V2_OK|NESTED_FAULT|PANIC|EXCEPTION)|\[pmm\] regions=|\[pmm\] allocated=|\[heap\] capacity=|permission_roles=ok' "$log"; then exit 1; fi
    python3 - "$mode" "$log" <<'PYTEST'
import re,sys
from pathlib import Path
mode,path=sys.argv[1:]
log=Path(path).read_text()
if mode=="permission-code":
    address=int(re.search(r"kernel_ip=(0x[0-9a-f]+)",log)[1],16)&~4095
    error="RequiredExecute"
    assert re.search(r"permission_controls .*nxe=true",log)
else:
    address=int(re.search(r"\[stack\] kernel_rsp=.* base=(0x[0-9a-f]+)",log)[1],16)
    error="RequiredWrite"
    assert re.search(r"permission_controls wp=true",log)
assert f"[ERROR] [paging] Rejected image permissions: {error}({address})" in log
PYTEST
    mkdir -p "$root/out"
    cp "$log" "$root/out/$mode-rejected.log"
    exit 0
 fi
 if [[ $mode == section-overlap || $mode == section-resource ]] && grep -Fxq 'VEYRA_BOOT_ERROR PE_SECTIONS' <<<"$snapshot"; then
    cat "$log"
    grep -Fq '[paging] permission_roles=ok' "$log"
    if grep -Eq 'VEYRA_(KERNEL_BOOT_OK|PART00087_READY|BOOTINFO_V2_OK|NESTED_FAULT|PANIC|EXCEPTION)|\[pmm\] regions=|\[pmm\] allocated=|\[heap\] capacity=|access_audit=ok|\[pe\] validated' "$log"; then exit 1; fi
    if [[ $mode == section-overlap ]]; then
        grep -Fq '[ERROR] [pe] Rejected PE section inventory: Overlap(1)' "$log"
    else
        grep -Fq '[ERROR] [pe] Rejected PE section inventory: ResourceRole' "$log"
    fi
    mkdir -p "$root/out"
    cp "$log" "$root/out/$mode-rejected.log"
    exit 0
 fi
 if [[ $mode == protection-hole || $mode == protection-role ]] && grep -Fxq 'VEYRA_BOOT_ERROR PROTECTION_PLAN' <<<"$snapshot"; then
    cat "$log"
    grep -Fq '[pe] access_audit=ok' "$log"
    if grep -Eq 'VEYRA_(KERNEL_BOOT_OK|PART00087_READY|BOOTINFO_V2_OK|NESTED_FAULT|PANIC|EXCEPTION)|\[pmm\] regions=|\[pmm\] allocated=|\[heap\] capacity=|\[protection\] plan=ok' "$log"; then exit 1; fi
    python3 - "$mode" "$log" <<'PYTEST'
import re,sys
from pathlib import Path
mode,path=sys.argv[1:]
log=Path(path).read_text()
base=int(re.search(r"\[image\] validated base=(0x[0-9a-f]+)",log)[1],16)
if mode=="protection-hole":
    error="Coverage"
    address=base
else:
    error="PolicyMismatch"
    address=base+int(re.search(r"\[pe\] section name=\S+ rva=(0x[0-9a-f]+) [^\n]+ role=rw",log)[1],16)
assert f"[ERROR] [protection] Rejected image protection plan: {error}({address})" in log
PYTEST
    mkdir -p "$root/out"
    cp "$log" "$root/out/$mode-rejected.log"
    exit 0
 fi
 if [[ $mode == pte-width || $mode == pte-link ]] && grep -Fxq 'VEYRA_BOOT_ERROR PTE_ENCODING' <<<"$snapshot"; then
    cat "$log"
    grep -Fq '[protection] plan=ok' "$log"
    grep -Fq '[pte] format ' "$log"
    if grep -Eq 'VEYRA_(KERNEL_BOOT_OK|PART00087_READY|BOOTINFO_V2_OK|NESTED_FAULT|PANIC|EXCEPTION)|\[pmm\] regions=|\[pmm\] allocated=|\[heap\] capacity=|\[pte\] encode=ok' "$log"; then exit 1; fi
    python3 - "$mode" "$log" <<'PYTEST'
import re,sys
from pathlib import Path
mode,path=sys.argv[1:]
log=Path(path).read_text()
if mode=="pte-width":
    bits=int(re.search(r"\[pte\] format .*physical_bits=(\d+)",log)[1])
    assert f"[ERROR] [pte] Rejected fresh entry: Address({1<<bits})" in log
    assert "[pte] leaf_range " not in log
else:
    assert "[ERROR] [pte] Rejected fresh entry: Flags(131)" in log
    assert "[pte] leaf_range " in log
PYTEST
    mkdir -p "$root/out"
    cp "$log" "$root/out/$mode-rejected.log"
    exit 0
 fi
 if [[ $mode == arena-alias || $mode == arena-dirty ]] && grep -Fxq 'VEYRA_BOOT_ERROR PAGING_ARENA' <<<"$snapshot"; then
    cat "$log"
    grep -Fq '[pte] encode=ok' "$log"
    if grep -Eq 'VEYRA_(KERNEL_BOOT_OK|PART00087_READY|BOOTINFO_V2_OK|NESTED_FAULT|PANIC|EXCEPTION)|\[pmm\] regions=|\[pmm\] allocated=|\[heap\] capacity=|\[arena\] empty=ok' "$log"; then exit 1; fi
    python3 - "$mode" "$log" <<'PYTEST'
import re,sys
from pathlib import Path
mode,path=sys.argv[1:]
log=Path(path).read_text()
if mode=="arena-alias":
    last=int(re.search(r"\[resources\] region=page_tables start=0x[0-9a-f]+ end=(0x[0-9a-f]+)",log)[1],16)-4096
    assert f"[ERROR] [arena] Rejected paging arena: Alias({last})" in log
    assert "[arena] validated" not in log
else:
    assert "[arena] validated" in log
    assert "[ERROR] [arena] Rejected paging arena: Dirty { frame: 63, slot: 511, value: 1 }" in log
PYTEST
    mkdir -p "$root/out"
    cp "$log" "$root/out/$mode-rejected.log"
    exit 0
 fi
 if [[ $mode == fresh-capacity || $mode == fresh-alias ]] && grep -Fxq 'VEYRA_BOOT_ERROR FRESH_HIERARCHY' <<<"$snapshot"; then
    cat "$log"
    grep -Fq '[arena] empty=ok' "$log"
    if grep -Eq 'VEYRA_(KERNEL_BOOT_OK|PART00087_READY|BOOTINFO_V2_OK|NESTED_FAULT|PANIC|EXCEPTION)|\[pmm\] regions=|\[pmm\] allocated=|\[heap\] capacity=|\[fresh\] (built|readback=ok)' "$log"; then exit 1; fi
    python3 - "$mode" "$log" <<'PYTEST'
import re,sys
from pathlib import Path
mode,path=sys.argv[1:]
log=Path(path).read_text()
if mode=="fresh-capacity":
    assert "[ERROR] [fresh] Rejected inactive hierarchy: Exhausted" in log
else:
    base=int(re.search(r"\[image\] validated base=(0x[0-9a-f]+)",log)[1],16)
    assert f"[ERROR] [fresh] Rejected inactive hierarchy: Readback({base})" in log
PYTEST
    mkdir -p "$root/out"
    cp "$log" "$root/out/$mode-rejected.log"
    exit 0
 fi
 if [[ $mode == audit-extra || $mode == audit-orphan ]] && grep -Fxq 'VEYRA_BOOT_ERROR RAW_HIERARCHY' <<<"$snapshot"; then
    cat "$log"
    grep -Fq '[fresh] readback=ok' "$log"
    if grep -Eq 'VEYRA_(KERNEL_BOOT_OK|PART00087_READY|BOOTINFO_V2_OK|NESTED_FAULT|PANIC|EXCEPTION)|\[pmm\] regions=|\[pmm\] allocated=|\[heap\] capacity=|\[audit\] census=ok' "$log"; then exit 1; fi
    python3 - "$mode" "$log" <<'PYTEST'
import re,sys
from pathlib import Path
mode,path=sys.argv[1:]
log=Path(path).read_text()
if mode=="audit-extra":
    va=int(re.search(r"\[audit\] inject extra_va=(0x[0-9a-f]+)",log)[1],16)
    assert f"[ERROR] [audit] Rejected raw hierarchy: UnexpectedMapping({va})" in log
else:
    assert "[audit] inject orphan_frame=63 slot=511" in log
    assert "[ERROR] [audit] Rejected raw hierarchy: Orphan { frame: 63, slot: 511 }" in log
PYTEST
    mkdir -p "$root/out"
    cp "$log" "$root/out/$mode-rejected.log"
    exit 0
 fi
 if [[ $mode == fbmap-overlap || $mode == fbmap-alias ]] && grep -Fxq 'VEYRA_BOOT_ERROR FB_MAPPING' <<<"$snapshot"; then
    cat "$log"
    grep -Fq '[audit] census=ok' "$log"
    if grep -Eq 'VEYRA_(KERNEL_BOOT_OK|PART00087_READY|BOOTINFO_V2_OK|NESTED_FAULT|PANIC|EXCEPTION)|\[pmm\] regions=|\[pmm\] allocated=|\[heap\] capacity=|\[fbmap\] coverage=ok' "$log"; then exit 1; fi
    python3 - "$mode" "$log" <<'PYTEST'
import re,sys
from pathlib import Path
mode,path=sys.argv[1:]
log=Path(path).read_text()
last=int(re.search(r"\[fbmap\] span .* page_end=(0x[0-9a-f]+)",log)[1],16)-4096
prefix="[ERROR] [fbmap] Rejected framebuffer mapping prerequisites: "
if mode=="fbmap-overlap":
    assert prefix+f"FreeOverlap({last})" in log
    assert "[fbmap] ownership=ok" not in log
else:
    assert prefix+f"Alias {{ va: {last}, pa: {last-4096} }}" in log
    assert "[fbmap] ownership=ok" in log and "[fbmap] cache " in log
PYTEST
    mkdir -p "$root/out"
    cp "$log" "$root/out/$mode-rejected.log"
    exit 0
 fi
 if [[ $mode == mtrr-default || $mode == mtrr-mask ]] && grep -Fxq 'VEYRA_BOOT_ERROR MTRR_INVENTORY' <<<"$snapshot"; then
    cat "$log"
    grep -Fq '[fbmap] coverage=ok' "$log"
    if grep -Eq 'VEYRA_(KERNEL_BOOT_OK|PART00087_READY|BOOTINFO_V2_OK|NESTED_FAULT|PANIC|EXCEPTION)|\[pmm\] regions=|\[pmm\] allocated=|\[heap\] capacity=|\[mtrr\] snapshot=ok|\[mtrr\] framebuffer=checked' "$log"; then exit 1; fi
    python3 - "$mode" "$log" <<'PYTEST'
import re,sys
from pathlib import Path
mode,path=sys.argv[1:]
log=Path(path).read_text()
index="0x2ff" if mode=="mtrr-default" else "0x201"
actual=int(re.search(rf"\[mtrr\] msr index={index} value=(0x[0-9a-f]+)",log)[1],16)
injected=int(re.search(rf"\[mtrr\] inject index={index} value=(0x[0-9a-f]+)",log)[1],16)
if mode=="mtrr-default":
    assert injected==actual|0x100
    assert f"[ERROR] [mtrr] Rejected MTRR inventory: Default({injected})" in log
else:
    assert injected==actual|0xa00
    assert "[ERROR] [mtrr] Rejected MTRR inventory: Mask(0)" in log
PYTEST
    mkdir -p "$root/out"
    cp "$log" "$root/out/$mode-rejected.log"
    exit 0
 fi
 if [[ $mode == device-flags || $mode == device-cache ]] && grep -Fxq 'VEYRA_BOOT_ERROR DEVICE_PTE' <<<"$snapshot"; then
    cat "$log"
    grep -Fq '[mtrr] framebuffer=checked' "$log"
    if grep -Eq 'VEYRA_(KERNEL_BOOT_OK|PART00087_READY|BOOTINFO_V2_OK|NESTED_FAULT|PANIC|EXCEPTION)|\[pmm\] regions=|\[pmm\] allocated=|\[heap\] capacity=|\[device-pte\] encode=ok' "$log"; then exit 1; fi
    python3 - "$mode" "$log" <<'PYTEST'
import re,sys
from pathlib import Path
mode,path=sys.argv[1:]
log=Path(path).read_text()
va,original,word=(int(v,16) for v in re.search(r"\[device-pte\] inject va=(0x[0-9a-f]+) original=(0x[0-9a-f]+) word=(0x[0-9a-f]+)",log).groups())
last=int(re.search(r"\[fbmap\] span .* page_end=(0x[0-9a-f]+)",log)[1],16)-4096
assert va==last
if mode=="device-flags":
    assert word==original|4
    flags=word&~0x000ffffffffff000
    assert f"[ERROR] [device-pte] Rejected device word: Flags({flags})" in log
else:
    assert word==original^8
    assert f"[ERROR] [device-pte] Rejected device word: DevicePolicy({va})" in log
PYTEST
    mkdir -p "$root/out"
    cp "$log" "$root/out/$mode-rejected.log"
    exit 0
 fi
 if [[ $mode == combined-cache || $mode == combined-missing ]] && grep -Fxq 'VEYRA_BOOT_ERROR RAW_HIERARCHY' <<<"$snapshot"; then
    cat "$log"
    grep -Fq '[audit] census=ok' "$log"
    grep -Fq '[device-tree] readback=ok' "$log"
    if grep -Eq 'VEYRA_(KERNEL_BOOT_OK|PART00087_READY|BOOTINFO_V2_OK|NESTED_FAULT|PANIC|EXCEPTION)|\[pmm\] regions=|\[pmm\] allocated=|\[heap\] capacity=|\[device-tree\] audit=ok' "$log"; then exit 1; fi
    python3 - "$mode" "$log" <<'PYTEST'
import re,sys
from pathlib import Path
mode,path=sys.argv[1:]
log=Path(path).read_text()
va,original,word=(int(v,16) for v in re.search(r"\[device-tree\] inject va=(0x[0-9a-f]+) original=(0x[0-9a-f]+) word=(0x[0-9a-f]+)",log).groups())
last=int(re.search(r"\[fbmap\] span .* page_end=(0x[0-9a-f]+)",log)[1],16)-4096
assert va==last and original!=0
assert log.index("[device-tree] readback=ok") < log.index("[device-tree] inject") < log.index("[ERROR] [audit]")
if mode=="combined-cache":
    assert word==original^8
    assert f"[ERROR] [audit] Rejected raw hierarchy: DevicePolicy({va})" in log
else:
    assert word==0
    n=int(re.search(r"\[device-tree\] readback=ok .* leaves=(\d+)",log)[1])
    assert f"[ERROR] [audit] Rejected raw hierarchy: Missing {{ expected: {n}, actual: {n-1} }}" in log
PYTEST
    mkdir -p "$root/out"
    cp "$log" "$root/out/$mode-rejected.log"
    exit 0
 fi
 if [[ $mode == continuity-page || $mode == continuity-gate ]] && grep -Fxq 'VEYRA_BOOT_ERROR CONTINUITY' <<<"$snapshot"; then
    cat "$log"
    grep -Fq '[transition] unchanged' "$log"
    if grep -Eq 'VEYRA_(KERNEL_BOOT_OK|PART00087_READY|BOOTINFO_V2_OK|NESTED_FAULT|PANIC|EXCEPTION)|\[pmm\] regions=|\[pmm\] allocated=|\[heap\] capacity=|\[continuity\] audit=ok' "$log"; then exit 1; fi
    python3 - "$mode" "$log" <<'PYTEST'
import re,sys
from pathlib import Path
mode,path=sys.argv[1:]
log=Path(path).read_text()
if mode=="continuity-page":
    va,original,word=map(lambda x:int(x,16),re.search(r"\[continuity\] inject page=(0x[0-9a-f]+) original=(0x[0-9a-f]+) word=(0x[0-9a-f]+)",log).groups())
    top=int(re.search(r"\[continuity\] live .* stack_top=(0x[0-9a-f]+)",log)[1],16)
    assert va==top-4096 and original==va|3|1<<63 and word==0
    assert f"[ERROR] [continuity] rejected Missing({va})" in log
else:
    idx,old,new=map(lambda x:int(x,0),re.search(r"\[continuity\] inject gate=(\d+) original=(0x[0-9a-f]+) word=(0x[0-9a-f]+)",log).groups())
    assert idx==255 and new==old^(1<<45)
    assert log.count("[continuity] gate index=")==255
    assert "[ERROR] [continuity] rejected Gate(255)" in log
PYTEST
    mkdir -p "$root/out"
    cp "$log" "$root/out/$mode-rejected.log"
    exit 0
 fi
 if [[ $mode == guard-remap || $mode == guard-neighbor ]] && grep -Fxq 'VEYRA_BOOT_ERROR STACK_GUARD_PLAN' <<<"$snapshot"; then
    cat "$log"
    grep -Fq '[transition] unchanged' "$log"
    grep -Fq '[audit] census=ok' "$log"
    if grep -Eq 'VEYRA_(KERNEL_BOOT_OK|PART00087_READY|BOOTINFO_V2_OK|NESTED_FAULT|PANIC|EXCEPTION)|\[pmm\] regions=|\[pmm\] allocated=|\[heap\] capacity=|\[guard\] audit=ok|\[continuity\] live' "$log"; then exit 1; fi
    python3 - "$mode" "$log" <<'PYTEST'
import re,sys
from pathlib import Path
mode,path=sys.argv[1:]
log=Path(path).read_text()
base,end=map(lambda x:int(x,16),re.search(r"\[guard\] policy base=(0x[0-9a-f]+) end=(0x[0-9a-f]+)",log).groups())
va,old,new=map(lambda x:int(x,16),re.search(r"\[guard\] inject va=(0x[0-9a-f]+) original=(0x[0-9a-f]+) word=(0x[0-9a-f]+)",log).groups())
rows=re.findall(r"\[guard\] raw va=(0x[0-9a-f]+) level=(\d+) slot=(0x[0-9a-f]+) word=(0x[0-9a-f]+)",log)
assert end-base==4096
if mode=="guard-remap":
    assert va==base and old==0 and new==va|3|1<<63 and len(rows)==1
    assert f"[ERROR] [guard] rejected GuardWord({va})" in log
else:
    assert va==end and old==va|3|1<<63 and new==0 and len(rows)==2
    assert int(rows[0][0],16)==base and int(rows[0][3],16)==0
    assert f"[ERROR] [guard] rejected Usable({va})" in log
assert int(rows[-1][0],16)==va and int(rows[-1][3],16)==new
assert log.index("[transition] unchanged")<log.index("[guard] inject")<log.index("[guard] raw")<log.index("[ERROR] [guard]")
PYTEST
    mkdir -p "$root/out"
    cp "$log" "$root/out/$mode-rejected.log"
    exit 0
 fi
 if [[ $mode == trampoline-record || $mode == trampoline-observation ]] && grep -Fxq 'VEYRA_BOOT_ERROR TRAMPOLINE' <<<"$snapshot"; then
    cat "$log"
    grep -Fq '[continuity] audit=ok' "$log"
    if grep -Eq 'VEYRA_(KERNEL_BOOT_OK|PART00087_READY|BOOTINFO_V2_OK|NESTED_FAULT|PANIC|EXCEPTION)|\[pmm\] regions=|\[pmm\] allocated=|\[heap\] capacity=|\[trampoline\] audit=ok' "$log"; then exit 1; fi
    python3 - "$mode" "$log" <<'PYTEST'
import re,sys
from pathlib import Path
mode,path=sys.argv[1:]
log=Path(path).read_text()
kind="record" if mode=="trampoline-record" else "observation"
idx,old,new=map(lambda x:int(x,0),re.search(rf"\[trampoline\] inject {kind} index=(\d+) original=(0x[0-9a-f]+) word=(0x[0-9a-f]+)",log).groups())
records=re.findall(r"\[trampoline\] record index=(\d+) word=(0x[0-9a-f]+)",log)
samples=re.findall(r"\[trampoline\] sample index=(\d+) word=(0x[0-9a-f]+)",log)
assert len(records)==16
if kind=="record":
    assert idx==15 and old==int(records[15][1],16) and new==old^1 and not samples
    assert "[ERROR] [trampoline] rejected Checksum" in log
else:
    assert idx==1 and len(samples)==8 and old==int(samples[1][1],16) and old==int(records[4][1],16) and new==old^4096
    assert "[ERROR] [trampoline] rejected Observation" in log
assert log.index("[continuity] audit=ok")<log.index("[trampoline] inject")<log.index("[ERROR] [trampoline]")
PYTEST
    mkdir -p "$root/out"
    cp "$log" "$root/out/$mode-rejected.log"
    exit 0
 fi
 if [[ $mode == activation-checksum || $mode == activation-stale || $mode == activation-arena ]] && grep -Fxq 'VEYRA_BOOT_ERROR ACTIVATION_DECISION' <<<"$snapshot"; then
    cat "$log"
    grep -Fq '[mp] gate' "$log"
    if grep -Eq 'VEYRA_(KERNEL_BOOT_OK|PART00087_READY|BOOTINFO_V2_OK|NESTED_FAULT|PANIC|EXCEPTION)|\[pmm\] regions=|\[pmm\] allocated=|\[heap\] capacity=|\[activation\] decision=' "$log"; then exit 1; fi
    python3 - "$mode" "$log" <<'PYTEST'
import re,sys,struct
from pathlib import Path
mode,path=sys.argv[1:]
log=Path(path).read_text()
rows=re.findall(r"\[activation\] record index=(\d+) word=(0x[0-9a-f]+)",log)
assert [int(i) for i,w in rows]==list(range(20))
words=[int(w,16) for i,w in rows]
def fnv(words):
    h=0xcbf29ce484222325
    for byte in struct.pack("<%dQ"%len(words),*words):h=((h^byte)*0x100000001b3)&0xffffffffffffffff
    return h
assert words[0]==int.from_bytes(b"VELIXAD1","little") and words[1:3]==[1,160]
assert words[19]==fnv(words[:19]) and words[18]&0x700==0x700
if mode=="activation-checksum":
    old,new=map(lambda x:int(x,16),re.search(r"inject checksum index=19 original=(0x[0-9a-f]+) word=(0x[0-9a-f]+)",log).groups())
    assert old==words[19] and new==old^1
    error="Checksum"
elif mode=="activation-stale":
    old,new,receipt=map(lambda x:int(x,16),re.search(r"inject stale index=10 original=(0x[0-9a-f]+) word=(0x[0-9a-f]+) resealed=(0x[0-9a-f]+)",log).groups())
    assert old==words[10] and new==old^1
    words[10]=new
    assert receipt==fnv(words[:19])
    error="Stale"
else:
    addr,old,new=map(lambda x:int(x,16),re.search(r"inject arena address=(0x[0-9a-f]+) original=(0x[0-9a-f]+) word=(0x[0-9a-f]+)",log).groups())
    assert addr==words[9]+64*4096-8 and old==0 and new==1
    error="ArenaChanged"
assert "[ERROR] [activation] rejected "+error in log
assert log.index("[mp] gate")<log.index("[activation] record index=19")<log.index("[activation] inject")<log.index("[ERROR] [activation]")
PYTEST
    mkdir -p "$root/out"
    cp "$log" "$root/out/$mode-rejected.log"
    exit 0
 fi
 if [[ $mode == recovery-map || $mode == recovery-checksum || $mode == recovery-padding || $mode == recovery-geometry ]] && grep -Fxq 'VEYRA_BOOT_ERROR RECOVERY_SLOT' <<<"$snapshot"; then
    cat "$log"
    grep -Fq '[activation] decision=retain-inherited' "$log"
    if grep -Eq 'VEYRA_(KERNEL_BOOT_OK|PART00087_READY|BOOTINFO_V2_OK|NESTED_FAULT|PANIC|EXCEPTION)|\[pmm\] regions=|\[pmm\] allocated=|\[heap\] capacity=|\[recovery\] retained=' "$log"; then exit 1; fi
    python3 - "$mode" "$log" <<'PYTEST'
import re,sys,struct
from pathlib import Path
mode,path=sys.argv[1:]
log=Path(path).read_text()
base,end=map(lambda x:int(x,16),re.search(r"\[resources\] region=recovery start=(0x[0-9a-f]+) end=(0x[0-9a-f]+) bytes=4096 alignment=4096",log).groups())
assert base%4096==0 and end-base==4096
if mode=="recovery-map":
    a,old,new=map(lambda x:int(x,16),re.search(r"inject mapping va=(0x[0-9a-f]+) original=(0x[0-9a-f]+) flags=(0x[0-9a-f]+)",log).groups())
    assert a==base and old==0x8000000000000003 and new==old^2
    assert "[recovery] published" not in log and "[recovery] record index=" not in log
    error="Mapping"
else:
    rows=re.findall(r"\[recovery\] record index=(\d+) word=(0x[0-9a-f]+)",log)
    assert [int(i) for i,w in rows]==list(range(49))
    words=[int(w,16) for i,w in rows];h=0xcbf29ce484222325
    for byte in struct.pack("<48Q",*words[:48]):h=((h^byte)*0x100000001b3)&0xffffffffffffffff
    assert words[:8]==[int.from_bytes(b"VELIXRS2","little"),2,392,base,1,1,16,20] and words[48]==h
    assert "[recovery] published" in log
    if mode=="recovery-geometry":
        idx,old,new,seal=map(lambda x:int(x,0),re.search(r"inject geometry index=(\d+) original=(0x[0-9a-f]+) word=(0x[0-9a-f]+) resealed=(0x[0-9a-f]+)",log).groups())
        assert (idx,old,new)==(47,words[47],words[47]-8)
        words[47]=new;h=0xcbf29ce484222325
        for byte in struct.pack("<48Q",*words[:48]):h=((h^byte)*0x100000001b3)&0xffffffffffffffff
        assert seal==h
        error="Geometry"
    else:
        kind="checksum" if mode=="recovery-checksum" else "padding"
        idx,old,new=map(lambda x:int(x,0),re.search(rf"inject {kind} index=(\d+) original=(0x[0-9a-f]+) word=(0x[0-9a-f]+)",log).groups())
        assert (idx,old,new)==((12,words[12],words[12]^1) if kind=="checksum" else (510,0,1))
        error="Checksum" if kind=="checksum" else "Padding"
assert "[alternate] pre" not in log
assert "[ERROR] [recovery] rejected "+error in log
assert log.index("[activation] decision=")<log.index("[recovery] inject")<log.index("[ERROR] [recovery]")
PYTEST
    mkdir -p "$root/out"
    cp "$log" "$root/out/$mode-rejected.log"
    exit 0
 fi
 if [[ $mode == recovery-stack-guard || $mode == recovery-stack-top || $mode == recovery-stack-canary ]] && grep -Fxq 'VEYRA_BOOT_ERROR RECOVERY_STACK' <<<"$snapshot"; then
    cat "$log"
    if grep -Eq 'VEYRA_(KERNEL_BOOT_OK|PART00087_READY|BOOTINFO_V2_OK|NESTED_FAULT|PANIC|EXCEPTION)|\[pmm\] regions=|\[pmm\] allocated=|\[heap\] capacity=|\[recovery-stack\] retained=' "$log"; then exit 1; fi
    python3 - "$mode" "$log" <<'PYTEST'
import re,sys
from pathlib import Path
mode,path=sys.argv[1:]
log=Path(path).read_text()
base,top=map(lambda x:int(x,16),re.search(r"\[resources\] region=recovery_stack start=(0x[0-9a-f]+) end=(0x[0-9a-f]+) bytes=65536 alignment=4096",log).groups())
assert base%4096==0 and top-base==65536
if mode=="recovery-stack-canary":
    idx,old,new=map(lambda x:int(x,0),re.search(r"inject canary index=(\d+) original=(0x[0-9a-f]+) word=(0x[0-9a-f]+)",log).groups())
    assert idx==511 and old==(0x564c585253544b31^((idx*0x9e3779b97f4a7c15)&0xffffffffffffffff)) and new==old^1
    assert "[recovery-stack] frame " in log and "scrub=ok switched=false" in log
    err="Canary(511)"
else:
    va,old,new=map(lambda x:int(x,16),re.search(r"inject mapping va=(0x[0-9a-f]+) original=(0x[0-9a-f]+) word=(0x[0-9a-f]+)",log).groups())
    if mode=="recovery-stack-guard":
        assert (va,old,new)==(base,0,base|0x8000000000000003)
        err=f"GuardMapping({va})"
    else:
        assert (va,old,new)==(top-4096,(top-4096)|0x8000000000000003,0)
        err=f"UsableMapping({va})"
    assert "[recovery-stack] audit=ok" not in log and "[recovery-stack] frame" not in log
assert "[ERROR] [recovery-stack] rejected "+err in log
assert log.index("[recovery-stack] policy")<log.index("[recovery-stack] inject")<log.index("[ERROR] [recovery-stack]")
PYTEST
    mkdir -p "$root/out"
    cp "$log" "$root/out/$mode-rejected.log"
    exit 0
 fi
 if [[ $mode == alternate-top || $mode == alternate-observation ]] && grep -Fxq 'VEYRA_BOOT_ERROR ALTERNATE_STACK' <<<"$snapshot"; then
    cat "$log"
    if grep -Eq 'VEYRA_(KERNEL_BOOT_OK|PART00087_READY|BOOTINFO_V2_OK|NESTED_FAULT|PANIC|EXCEPTION)|\[pmm\] regions=|\[pmm\] allocated=|\[alternate\] audit=ok|\[recovery-stack\] retained=' "$log"; then exit 1; fi
    python3 - "$mode" "$log" <<'PYTEST'
import re,sys
from pathlib import Path
mode,path=sys.argv[1:]
log=Path(path).read_text()
assert "[recovery] published" in log
base,top=map(lambda x:int(x,16),re.search(r"\[resources\] region=recovery_stack start=(0x[0-9a-f]+) end=(0x[0-9a-f]+) bytes=65536",log).groups())
cr3=int(re.search(r"\[activation\] decision=.* root=(0x[0-9a-f]+)",log)[1],16)
checksum=int(re.search(r"\[recovery\] published .* checksum=(0x[0-9a-f]+)",log)[1],16)
rows=re.findall(r"\[alternate\] sample index=(\d+) word=(0x[0-9a-f]+)",log)
assert [int(i) for i,w in rows]==list(range(10))
words=[int(w,16) for i,w in rows]
result,before,after,root=map(lambda x:int(x,0),re.search(r"\[alternate\] returned result=(\d+) bsp_before=(0x[0-9a-f]+) bsp_after=(0x[0-9a-f]+) root=(0x[0-9a-f]+)",log).groups())
assert before==after and root==cr3 and words[1]==cr3 and words[9]&0x67300==0
if mode=="alternate-top":
    old,new=map(lambda x:int(x,16),re.search(r"inject top original=(0x[0-9a-f]+) requested=(0x[0-9a-f]+)",log).groups())
    assert old==top and new==top-16 and result==0 and words[2:9]==[0]*7
    assert "[alternate] not_switched stack_zero=true" in log and "[alternate] frame" not in log
    err="Result"
else:
    idx,old,new=map(lambda x:int(x,0),re.search(r"inject observation index=(\d+) original=(0x[0-9a-f]+) word=(0x[0-9a-f]+)",log).groups())
    assert (idx,old,new)==(2,top-40,(top-40)^8)
    assert result==1 and words[2]==top-40 and words[0]==words[6] and words[5]==words[7]==cr3 and words[4]==words[8]==checksum
    assert "[alternate] frame " in log and "scrub=ok" in log
    err="Sample"
assert "[ERROR] [alternate] rejected "+err in log
assert log.index("[alternate] pre")<log.index("[alternate] inject")<log.index("[ERROR] [alternate]")
PYTEST
    mkdir -p "$root/out"
    cp "$log" "$root/out/$mode-rejected.log"
    exit 0
 fi
 if [[ $mode == switchplan-stale || $mode == switchplan-policy || $mode == switchplan-inherited ]] && grep -Fxq 'VEYRA_BOOT_ERROR SWITCHPLAN' <<<"$snapshot"; then
    cat "$log"
    if grep -Eq 'VEYRA_(KERNEL_BOOT_OK|PART00087_READY|BOOTINFO_V2_OK|NESTED_FAULT|PANIC|EXCEPTION)|\[pmm\] regions=|\[pmm\] allocated=|\[switchplan\] decision=|\[switchplan\] retained=' "$log"; then exit 1; fi
    python3 - "$mode" "$log" <<'PYTEST'
import re,sys,struct
from pathlib import Path
mode,path=sys.argv[1:]
log=Path(path).read_text()
assert "[alternate] audit=ok" in log
def digest(words):
    h=0xcbf29ce484222325
    for v in struct.pack("<"+"Q"*len(words),*words):h=((h^v)*0x100000001b3)&0xffffffffffffffff
    return h
if mode=="switchplan-inherited":
    addr,old,new=map(lambda x:int(x,16),re.search(r"inject inherited address=(0x[0-9a-f]+) original=(0x[0-9a-f]+) word=(0x[0-9a-f]+)",log).groups())
    assert addr%4096==4088 and new==old^2
    before,after=map(lambda x:int(x,16),re.search(r"inherited changed baseline=(0x[0-9a-f]+) read=(0x[0-9a-f]+)",log).groups())
    assert before!=after and "[switchplan] record" not in log
    err="Changed"
else:
    rows=re.findall(r"\[switchplan\] record index=(\d+) word=(0x[0-9a-f]+)",log)
    assert [int(i) for i,w in rows]==list(range(50))
    words=[int(w,16) for i,w in rows]
    assert words[:3]==[int.from_bytes(b"VLXSWP01","little"),1,400] and words[49]==digest(words[:49])
    kind=mode.split("-")[1]
    idx,old,new,seal=map(lambda x:int(x,0),re.search(rf"inject {kind} index=(\d+) original=(0x[0-9a-f]+) word=(0x[0-9a-f]+) resealed=(0x[0-9a-f]+)",log).groups())
    if kind=="stale":
        assert (idx,old,new)==(24,words[24],words[24]^1);err="Stale"
    else:
        assert (idx,old,new)==(46,words[46],words[46]&~0x700) and old&0x700==0x700;err="Policy"
    words[idx]=new
    assert seal==digest(words[:49])
assert "[ERROR] [switchplan] rejected "+err in log
assert log.index("[alternate] audit=ok")<log.index("[switchplan] inject")<log.index("[ERROR] [switchplan]")
PYTEST
    mkdir -p "$root/out"
    cp "$log" "$root/out/$mode-rejected.log"
    exit 0
 fi
 if [[ $mode == executor-layout || $mode == executor-map || $mode == executor-byte ]] && grep -Fxq 'VEYRA_BOOT_ERROR EXECUTOR' <<<"$snapshot"; then
    cat "$log"
    if grep -Eq 'VEYRA_(KERNEL_BOOT_OK|PART00087_READY|BOOTINFO_V2_OK|NESTED_FAULT|PANIC|EXCEPTION)|\[pmm\] regions=|\[pmm\] allocated=|\[executor\] audit=|\[executor\] retained=' "$log"; then exit 1; fi
    python3 - "$mode" "$log" <<'PYTEST'
import re,sys
from pathlib import Path
mode,path=sys.argv[1:]
log=Path(path).read_text()
assert "decision=retain-inherited" in log
if mode=="executor-layout":
    i,old,new=map(lambda x:int(x,0),re.search(r"inject layout index=(\d+) original=(0x[0-9a-f]+) word=(0x[0-9a-f]+)",log).groups())
    assert i==3 and new==old+1 and "[executor] range" not in log
    err="Geometry"
elif mode=="executor-map":
    page,old,new=map(lambda x:int(x,16),re.search(r"inject mapping page=(0x[0-9a-f]+) original=(0x[0-9a-f]+) word=(0x[0-9a-f]+)",log).groups())
    assert page%4096==0 and old==1 and new==old|1<<63 and "[executor] range" not in log
    err="Mapping"
else:
    off,old,new=map(lambda x:int(x,0),re.search(r"inject byte offset=(\d+) original=(0x[0-9a-f]+) word=(0x[0-9a-f]+)",log).groups())
    assert (off,old,new)==(67,0x0f,0x0e) and "[executor] range name=code" in log
    err="Encoding"
assert log.index("[switchplan] decision=")<log.index("[executor] inject")<log.index("[ERROR] [executor] rejected "+err)
assert "[executor] code start=" not in log
PYTEST
    mkdir -p "$root/out"
    cp "$log" "$root/out/$mode-rejected.log"
    exit 0
 fi
 if grep -Eq 'VEYRA_(NESTED_FAULT|BOOT_ERROR)' <<<"$snapshot"; then break; fi
 if grep -Fxq "$marker" <<<"$snapshot"; then
    cat "$log"
    echo "screendump out/screen.ppm" >&3
    sleep 1
    if [[ $mode == normal || $mode == retry || $mode == cache-alias || $mode == ram-cache-alias || $mode == transition-pge || $mode == transition-pcid || $mode == topology-id || $mode == topology-possible || $mode == mp-unavailable || $mode == mp-id ]]; then
        VEYRA_TEST_MODE="$mode" python3 "$root/verify.py"
        if [[ $mode == cache-alias || $mode == ram-cache-alias || $mode == transition-pge || $mode == transition-pcid || $mode == topology-id || $mode == topology-possible || $mode == mp-unavailable || $mode == mp-id ]]; then
            mkdir -p "$root/out"
            cp "$log" "$root/out/$mode.log"
        fi
        if [[ $mode == retry ]]; then
            grep -Fq "ExitBootServices attempt=1 status=0x8000000000000002" "$log"
            grep -Fq "exit_attempt=2 map_checksum=" "$log"
            mkdir -p "$root/out"
            cp "$log" "$root/out/retry.log"
        fi
    else
        python3 "$root/verify_fault.py" "$mode"
        mkdir -p "$root/out"
        cp out/screen.png "$root/out/$mode.png"
        cp "$log" "$root/out/$mode.log"
    fi
    exit 0
 fi
 if grep -Eq 'VEYRA_(PANIC|EXCEPTION|KERNEL_BOOT_OK)' <<<"$snapshot"; then break; fi
done
cat "$log"
exit 1
