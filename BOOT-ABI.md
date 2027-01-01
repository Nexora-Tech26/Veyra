# Velix loader handoff ABI v2 (Part 00052)

The loader encodes the header only after successful UEFI ExitBootServices.
The kernel decodes it and verifies its map before making a native BootInfo v2.
All integers are unsigned little-endian, offsets are byte offsets, and the
header is exactly 64 bytes. There is no Rust/C struct layout dependency.

| Offset | Size | Meaning |
|---:|---:|---|
| 0 | 8 | ASCII VELIXHOF |
| 8 | 2 | ABI version = 2 |
| 10 | 2 | Header bytes = 64 |
| 12 | 4 | Flags = 1 (bit 0: ExitBootServices succeeded; other bits zero) |
| 16 | 4 | Memory-map bytes, nonzero and at most 128 KiB |
| 20 | 4 | EFI descriptor stride, at least 40, multiple of 8 |
| 24 | 4 | EFI descriptor version = 1 |
| 28 | 4 | FNV-1a checksum of the exact final map bytes |
| 32 | 4 | UEFI revision (major at least 2) |
| 36 | 4 | Successful exit attempt (1 through 3) |
| 40 | 4 | Native BootInfo version = 2 |
| 44 | 4 | Reserved, must be zero |
| 48 | 8 | Map storage identity-mapped address, nonzero and 8-byte aligned |
| 56 | 4 | Storage capacity in bytes, multiple of 8, used bytes <= capacity <= 128 KiB |
| 60 | 4 | Ownership = 1 (retained loader image storage) |

The decoder rejects incorrect length, signatures, versions, flags, reserved
bits, invalid revisions and attempt counts. The map byte count must be an
exact multiple of stride. The declared capacity and address must match the
trusted kernel-local buffer, and the used prefix must match its checksum.
The complete backing range must be covered by EFI LoaderCode/LoaderData
descriptors, including when those descriptors are adjacent or unsorted.
These types are excluded from the allocator. The native map validator
also checks descriptor ranges and overlap.

For now storage remains static inside the EFI image (128 KiB) and firmware
snapshot/framebuffer values are still native Rust data. The kernel constructs
a slice only from the known local buffer, never from wire-provided addresses.
This does not establish a general external-loader pointer contract or prove
identity mapping independently. The checksum is an accidental corruption
check, not cryptographic authentication. ABI v1 is now historical and is
rejected because the additional bounds are mandatory.

CI covers exact offsets, malformed versions/flags/lengths/checksums, capacity,
null/misaligned/overflowing/mismatched addresses and loader coverage gaps or
non-loader descriptors. The `--test-handoff` image intentionally supplies an
unsupported version and `--test-address` supplies an incorrect aligned address
after ExitBootServices. Both must halt before startup. These injected errors
are absent from the published ISO.
