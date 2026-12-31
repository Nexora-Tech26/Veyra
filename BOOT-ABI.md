# Velix loader handoff ABI v1 (Part 00051)

The loader encodes the header only after successful UEFI ExitBootServices.
The kernel decodes it and verifies its map before making a native BootInfo v2.
All integers are unsigned little-endian, offsets are byte offsets, and the
header is exactly 48 bytes. There is no Rust/C struct layout dependency.

| Offset | Size | Meaning |
|---:|---:|---|
| 0 | 8 | ASCII VELIXHOF |
| 8 | 2 | ABI version = 1 |
| 10 | 2 | Header bytes = 48 |
| 12 | 4 | Flags = 1 (bit 0: ExitBootServices succeeded; other bits zero) |
| 16 | 4 | Memory-map bytes, nonzero and at most 128 KiB |
| 20 | 4 | EFI descriptor stride, at least 40, multiple of 8 |
| 24 | 4 | EFI descriptor version = 1 |
| 28 | 4 | FNV-1a checksum of the exact final map bytes |
| 32 | 4 | UEFI revision (major at least 2) |
| 36 | 4 | Successful exit attempt (1 through 3) |
| 40 | 4 | Native BootInfo version = 2 |
| 44 | 4 | Reserved, must be zero |

The decoder rejects incorrect length, signatures, versions, flags, reserved
bits, invalid revisions and attempt counts. The map byte count must equal the
separately supplied slice length and be an exact multiple of stride. The
checksum detects accidental map changes but is not cryptographic
authentication. The native map validator still checks ranges and overlap.

For now the map backing storage is static inside the EFI image; the firmware
snapshot and optional framebuffer are also native Rust values. The wire
metadata is used at the live loader-to-kernel boundary but this is not yet a
standalone executable ABI. The next step is explicit address, range and
ownership metadata for the map. No address supplied by an external loader is
dereferenced in this version.

CI exercises round-trip encoding, exact offsets, malformed headers, truncated
and oversized headers, invalid map layout, and checksum mismatch. The
`--test-handoff` image intentionally supplies an unsupported ABI version after
ExitBootServices and must emit HANDOFF_ABI rather than entering startup.
These injected errors are absent from the published ISO.
