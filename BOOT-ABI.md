# Velix loader handoff ABI v6 (Part 00081)

The loader encodes the header only after successful UEFI ExitBootServices.
The kernel decodes it and verifies its map before making a native BootInfo v2.
All integers are unsigned little-endian, offsets are byte offsets, and the
packet is exactly 3384 bytes. There is no Rust/C struct layout dependency.

| Offset | Size | Meaning |
|---:|---:|---|
| 0 | 8 | ASCII VELIXHOF |
| 8 | 2 | ABI version = 6 |
| 10 | 2 | Packet bytes = 3384 |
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
| 64 | 4 | Firmware revision |
| 68 | 2 | Vendor byte length (0–64) |
| 70 | 2 | Firmware flags: bit 0 = truncated; other bits zero |
| 72 | 8 | Total firmware configuration-table count |
| 80 | 8 | ACPI RSDP address |
| 88 | 8 | SMBIOS entry point address |
| 96 | 1 | Selected ACPI directory GUID version (0 absent, 1 or 2) |
| 97 | 1 | Selected SMBIOS directory GUID version (0 absent, 2 or 3) |
| 98 | 6 | Reserved, all zero |
| 104 | 64 | Sanitized printable ASCII vendor, zero-padded |
| 168 | 4 | FNV-1a checksum of bytes 64–167 inclusive |
| 172 | 4 | Reserved, must be zero |
| 176 | 4 | Framebuffer presence (0 absent, 1 present) |
| 180 | 4 | Bytes per pixel (2 or 4) |
| 184 | 8 | Identity-mapped framebuffer base |
| 192 | 8 | Used byte extent (pitch × height × bytes per pixel) |
| 200 | 4 | Visible width in pixels |
| 204 | 4 | Visible height in pixels |
| 208 | 4 | Pitch in pixels |
| 212 | 4 | Pixel format (0 RGBX, 1 BGRX, 2 bitmask) |
| 216 | 12 | Red, green, blue masks, three u32 values |
| 228 | 4 | Reserved, must be zero |
| 232 | 4 | FNV-1a checksum of bytes 176–231 inclusive if present |
| 236 | 4 | Reserved, must be zero |
| 240 | 8 | Loaded image base, 4 KiB aligned |
| 248 | 8 | Exact image bytes |
| 256 | 4 | Loaded Image Protocol revision 0x1000 |
| 260 | 4 | Image code type = EfiLoaderCode (1) |
| 264 | 4 | Image data type = EfiLoaderData (2) |
| 268 | 4 | FNV-1a checksum of bytes 240–267 inclusive |
| 272 | 8 | MP extension magic VELIXMP1 |
| 280 | 2 | MP extension version = 1 |
| 282 | 2 | MP extension bytes = 3112 |
| 284 | 4 | State: 0 unavailable, 1 valid, 2 call error, 3 malformed, 4 observed change |
| 288 | 2 | Total processor records, 1–256 when valid |
| 290 | 2 | Enabled processor count |
| 292 | 2 | WhoAmI index, 65535 when invalid/unavailable |
| 294 | 2 | Reserved zero |
| 296 | 8 | Raw EFI status, nonzero only for unavailable/call error |
| 304 | 3072 | 256 little-endian records, each u64 ProcessorId + u32 flags; unused records all zero |
| 3376 | 4 | FNV-1a checksum of bytes 272–3375 inclusive |
| 3380 | 4 | Reserved zero |

The decoder rejects incorrect length, signatures, versions, flags, reserved
bits, invalid revisions and attempt counts. The map byte count must be an
exact multiple of stride. The declared capacity and address must match the
trusted kernel-local buffer, and the used prefix must match its checksum.
The complete backing range must be covered by EFI LoaderCode/LoaderData
descriptors, including when those descriptors are adjacent or unsorted.
These types are excluded from the allocator. The native map validator
also checks descriptor ranges and overlap.

The firmware extension is independently validated: lengths and truncation
must agree (a 64-byte capture is marked truncated); the vendor prefix must be
printable ASCII, padding zero. Version 0 requires a zero address; supported
versions require nonzero addresses. The configuration-table count must cover
the number of present directory entries. The extension checksum detects
accidental changes. No firmware table address is dereferenced during decoding;
the existing ACPI/SMBIOS parsers validate the target range and structures.

The framebuffer extension uses all zeros for absence. A present screen is
validated for marker, reserved bytes, checksum, supported pixel format, masks,
minimum dimensions, pitch, alignment, checked byte bounds, and exact match
to the trusted local GOP capture. Only the used byte extent is encoded, not
the entire aperture size. No native screen argument crosses the entry boundary;
the reconstructed screen is used for progress and the final dashboard. The
capture is still retained in the same EFI image as a trust anchor; no wire
address is dereferenced independently.

For now storage remains static inside the EFI image (128 KiB). The kernel constructs
a slice only from the known local buffer, never from wire-provided addresses.
This does not establish a general external-loader pointer contract or prove
identity mapping independently. The checksum is an accidental corruption
check, not cryptographic authentication. ABI v1 through v5 are historical and are rejected by this decoder.

CI covers exact offsets, malformed versions/flags/lengths/checksums, capacity,
null/misaligned/overflowing/mismatched addresses and loader coverage gaps or
non-loader descriptors. The `--test-handoff` image intentionally supplies an
unsupported version and `--test-address` supplies an incorrect aligned address
after ExitBootServices. The `--test-firmware` image corrupts a firmware revision byte to exercise the independently checked extension. The `--test-framebuffer` image corrupts a width byte, and normal boot verifies reconstructed geometry and pixels against the QEMU screendump. All negative images must halt before startup. These injected errors
are absent from the published ISO.

## Kernel entry ABI v1 (Part 00055)

The EFI loader implementation lives in `src/loader.rs`. After a successful
ExitBootServices, it clears IF and DF and publishes the packet (3384 bytes as of Part 81) into
16-byte-aligned static storage, then calls the non-returning, named
`velix_entry` function with explicit AMD64 Microsoft x64 ("win64") ABI:

| Register | Type | Meaning |
|---|---|---|
| RCX | u64 | Identity-mapped address of the published packet |
| RDX | u64 | Packet byte count, exactly 3384 |
| R8 | u64 | Entry protocol version, exactly 1 (independent of wire ABI v6) |

The caller follows the Win64 stack alignment and shadow-space convention.
The storage state transitions once from empty to writing to ready to
consumed, with release/acquire ordering; there is no reset or second
publication. The entry validates version, exact size, alignment, nonzero
non-overflowing extent, matching trusted static address, and ready state
before copying from that trusted storage. An aligned but incorrect address is
never dereferenced. The slot remains owned by the EFI image; its actual
packet range must be covered by LoaderCode/LoaderData memory descriptors in
the verified map. The immutable map backing remains separate.

CI checks publication and consumption addresses, the ordering of receipts,
and the entry rejection paths. `--test-entry` supplies an incorrect aligned
address; `--test-entry-size` supplies a truncated length. Both must halt before
kernel progress, without faulting. These features are excluded from the ISO.

The same-image entry still uses local map storage and the local GOP capture.
As of Part 56 it no longer uses the UEFI stack in velix_entry. It does not
expose a general pointer contract, export a dynamically loadable entry point,
or produce a separate kernel executable.

## Dedicated BSP entry stack (Part 00056)

The loader reserves 256 KiB of page-aligned, image-static storage. The low
4 KiB is filled with a deterministic 512-word volatile canary; 252 KiB
remains usable. Its full extent must be covered by LoaderCode/LoaderData in
the final map with matching checksum. The top must equal the end of the
trusted range and be 16-byte aligned, and the previous RSP must be outside it.
The trampoline clears IF/DF, sets RSP to the trusted top, clears RBP,
subtracts 32 bytes for Win64 shadow space, and CALLs velix_entry with the
same RCX/RDX/R8 entry contract. It never restores the old stack or returns.

The kernel checks bounds and 16-byte stack alignment at a compiled
non-leaf body (raw entry RSP is 8 mod 16 after CALL), verifies the full
canary before startup and ready, checks the retained map coverage again,
and translates every one of the 64 pages using the inherited paging
structures before the physical frame allocator starts. Identity translation
is verified, not individual write permissions or hardware guards.

Negative CI variants test misaligned top before the switch and corruption
of the last canary word before entering Rust. The normal ISO does not
inject either fault. The canary is a diagnostic only: it is not an unmapped
guard page and cannot guarantee detection of every overflow. This is
single-BSP startup storage; separate AP and per-thread stacks come later.

## Boot resource registry (Part 00057)

Entry ABI v1 and packet wire ABI v4 are unchanged. The kernel builds a fixed
eight-entry inventory from trusted image objects, never from unchecked wire
pointers. Exact byte intervals are half-open, and cannot overlap; adjacent
objects may share a physical page without aliasing bytes.

| Resource | Bytes | Alignment |
|---|---:|---:|
| Final memory map backing (full capacity) | 131072 | 8 |
| One-shot entry slot (including state and padding; 288 as of Part 59) | 256 | 16 |
| BSP stack including canary | 262144 | 4096 |
| Early heap storage | 65536 | 4096 |
| Double-fault emergency stack | 16384 | 16 |
| IDT | 4096 | 16 |
| GDT | 40 | 8 |
| TSS | 104 | 1 |

Every registered interval must have a nonzero address/extent, valid
alignment, a nonoverflowing end, a unique kind, no pairwise overlap, and
complete LoaderCode/LoaderData coverage in the retained memory map.
The inventory is validated after stack entry and fatal handler installation,
but before normal progress or either allocator. Once BootInfo validates the
map and builds the conventional free plan, every free page range must be
properly aligned and disjoint from every registered byte extent. No frame or
heap allocation is attempted on failure. The Part 57 byte total is 479632 (479664 as of Part 59), not yet
a deduplicated page count.

The CI-only `--test-resource-overlap` image aliases heap metadata with the
BSP stack and must reject before progress. `--test-resource-free` adds a
synthetic conflicting stack page to the checked plan and must reject before
allocation; it never alters the real firmware map. The published ISO
contains neither injection. The inventory covers these eight static
objects, not the complete image, the device framebuffer, ACPI/SMBIOS
targets, all global variables or firmware paging structures. It asserts
ownership but is not a hardware protection mechanism.

## Boot page reservations (Part 00058)

Entry ABI v1 and packet wire ABI v4 are unchanged. The reservation inventory
is derived from the validated eight-object registry. Each nonempty byte
interval is rounded down at the start and up at the exclusive end to a
4 KiB boundary. A rounding overflow is rejected. Sorted page ranges that
overlap or touch are merged without dynamic allocation (maximum eight
ranges). Nonadjacent ranges and holes remain separate.

Every merged range is independently checked for full LoaderCode/LoaderData
coverage. Reported counts distinguish unique pages from duplicate page
claims (sum of individual rounded page counts minus union page count; not
the number of distinct shared pages). Slack equals union size minus the
479632 exact object bytes in Part 58 (479664 as of Part 59). The entire candidate free-frame plan is checked
against the merged reservations, in addition to the earlier byte registry.
The first allocated pair must not lie in the reservation inventory, and
the recycling API must reject a real reserved page without modifying its
allocation, release or remaining-page counters.

CI independently reconstructs the rounded union from the eight runtime
resource reports and compares every range and statistic. The
`--test-reservation-free` variant injects one reserved page only into the
page inventory gate, proving rejection before physical or heap allocation;
the map and real free plan are not mutated. The normal ISO has no injection.
No EFI pages are reclaimed, no page permissions are changed, and there is
still no complete loaded-image extent in the registry.

## Loaded image reservation (Part 00059)

Entry ABI v1 remains unchanged. Wire ABI v5 adds a 32-byte image record after
the unchanged 64-byte framebuffer record. The retained entry slot is now
288 bytes including state and padding. The loader calls HandleProtocol for
EFI_LOADED_IMAGE_PROTOCOL on its own image handle, checks the status and
interface alignment, then copies scalar fields before any final map
request. The protocol is firmware-owned and assumed readable; no pointer
to it survives exit. Only revision 0x1000 and loader code/data types are
accepted. Exact byte containment and outward 4 KiB rounding reject address
overflow. Before exit and after decoding, the complete rounded interval
must be covered by LoaderCode/LoaderData. Both entry function addresses
and all eight exact static resource extents must lie inside the exact
image interval; their rounded page union must be a subset of its pages.
The full interval independently rejects any free-plan overlap and the
frame recycler rejects its base page without changing counters. Counts
for the object union and the additional image pages are kept separate to
avoid double counting. CI checks the reported bytes against the generated
PE SizeOfImage and tests both wire corruption and a false free claim at
the image base. No wire address is dereferenced. This is still a
same-image handoff, not a PE loader, a separate kernel executable, or
hardware page protection.

## Inherited image mappings (Part 00060)

Wire ABI v5 and entry ABI v1 remain unchanged. After the final memory-map
validator and full-image free-plan gate, the kernel walks CR3 for every
aligned 4 KiB subpage of the rounded loaded image. It requires the returned
physical address to equal the virtual address and the leaf size to be one
of 4 KiB, 2 MiB or 1 GiB. The report counts subpages by the leaf size, not
unique leaf entries. The dedicated stack uses the same range checker. The
page-table reader limits access to aligned full eight-byte entries within
validated RAM descriptors, using the existing inherited identity-access
assumption for the table frames themselves. This is not a general safe
page-table walker for untrusted arbitrary CR3 values. Two isolated CI
builds inject a missing translation or an alias of the last image page
into the lookup result; no active page table is modified. Both must fail
before frame allocator construction, while the normal ISO must cover the
entire PE extent and boot. It does not check effective execute/write
permissions, reserve the page-table frames themselves or change CR3.

## Inherited image table-frame inventory (Part 00061)

Wire ABI v5 and entry ABI v1 remain unchanged. The physical address of
every page-table entry read during full-image identity verification is
rounded to its containing 4 KiB frame. The complete frame must belong to
a validated UEFI RAM descriptor of type 1 through 6; conventional memory
is rejected even if attributes would make it unavailable. The fixed
256-frame sorted inventory deduplicates physical frames while preserving
the count of actual entry reads, independently of leaf size. It must
include the masked CR3 root and remain disjoint from the image itself.
The full candidate physical free plan is checked against every frame
before allocator construction, without clipping or reclaiming memory.
The first frame pair must not alias the inventory and the usual recycler
rejects every table frame without changing counters. CI verifies the
entry-read count (levels per 4 KiB leaf, levels minus one per 2 MiB leaf,
levels minus two per 1 GiB leaf, counted for each inspected subpage). It
also injects two failures at the real root: conventional ownership before
a read, and a conflicting free range before allocation. Only the image
paths are inventoried; this does not yet traverse the complete hierarchy,
change CR3 or write PTEs. The existing inherited physical-access
assumption still applies to the actual volatile table reads.

## Complete inherited hierarchy census (Part 00062)

Wire ABI v5 and entry ABI v1 remain unchanged. After the image translation
walk and its free-plan gate, a second read-only traversal visits all
present branches reachable from the masked CR3 root. A frame must be fully
owned UEFI RAM of type 1 through 6 before any of its 512 entries are read.
The scanner uses at most 8192 distinct frames in static image storage and four/five recursion levels;
same-level shared table references increase the shared counter but do not
rescan a physical table, while cross-level reuse (including recursive
mappings) is conservatively rejected. Nonpresent entries are ignored. PT
bit 7 is PAT, not a large-page flag. PD and PDPT leaf alignment is checked
with the large-page PAT bit excluded; large-page flags at higher levels
are rejected. Leaf targets are not read or reserved by this census. The
report counts unique-table slots: absent + links + leaf entries = slots,
slots = 512 * frames, links = frames - 1 + shared. Image-path frames and
UEFI types must be a subset of the full inventory. The complete table
frame set is disjoint from the loaded image and from every candidate free
region before allocator construction; the actual recycler rejects all
these frames without changing counters. Negative CI variants substitute
an illegal present large-page flag at the last root slot or inject a free
claim on a real table not included in the earlier image-only inventory.
Neither changes the firmware tables, CR3 or the real free plan. The census
is bounded and rejects unsupported recursive mappings; it does not yet
validate every architectural reserved bit or effective access permission,
or prove the inherited direct physical-address access assumption.

## Inherited image permission audit (Part 00063)

The wire/entry ABI is unchanged. After the hierarchy free-plan gate, the
kernel walks each image subpage again, merging ancestor R/W and U/S bits
with AND and NX with OR. For the current supervisor context it models WP,
NXE, SMEP, SMAP and AC; enabled PKE/PKS are rejected rather than modeled.
Both entry-point pages must be executable, and every dedicated stack and
early heap page must permit supervisor data reads and writes. The report
counts page-table writable, user-accessible, executable, W+X and modeled
supervisor/user access, rather than distinct leaves. W+X and user-page
counts are diagnostic, not rejected by policy. The two negative variants
substitute a permission in a lookup result only, neither modifies a PTE.
The check does not validate all reserved bits, model other processor
restrictions, enforce W^X, or replace the firmware tables.

## Loaded PE section inventory (Part 00064)

Wire ABI v5 and entry ABI v1 remain unchanged. After the permission gate,
the kernel verifies supervisor read of the first image page and copies
4096 bytes via bounded reads into private stack storage. Only the header
is parsed; no untrusted raw section offset or section content is read.
The accepted format is an AMD64 PE32+ EFI application with 4 KiB section
alignment, power-of-two 512–4096 file alignment, at most 16 sections and
the entire declared header/table in the first page. SizeOfImage must match
the retained image, section page spans must be sorted and disjoint, and
declared flags must be RX, R or RW. Spans include the larger of virtual/
raw size rounded to pages; exact virtual-size containment is required for
both entry points and all eight boot resources. AddressOfEntryPoint must
match the actual loader function. The image page audit compares declared
section roles, header and gaps to effective supervisor access and U/S;
missing required access rejects boot while excess is counted but not
removed. A gap has no expected access. Discardable sections are not
reclaimed. Separate negative variants mutate only the copied header.
The parser is intentionally conservative and does not implement PE loading,
relocations, signature verification, or page-table changes.

## Image protection plan (Part 00065)

The wire and entry ABI are unchanged. After the section-access audit,
the kernel derives a bounded 34-range plan covering the entire image
interval in aligned 4 KiB pages. Adjacent equal targets are merged:
header/read-only sections are RO, code RX, writable sections RW, and gaps
nonpresent. Future leaf permission bits are respectively P|NX, P,
P|RW|NX, and zero, always supervisor-only. A second pass checks the
complete aligned nonoverlapping coverage against the validated PE role
for every page and rejects redundant adjacent ranges. Both entry points
must be wholly within RX ranges, and all eight validated live resources
must fit RW ranges. The serial report includes each interval, target
permission bits, aggregate counts and current WP/NXE state. Separate
CI variants introduce a hole or substitute RX for the first RW range in
the private plan and must halt before physical allocation. No active
mapping, control register, PAT/cache or A/D attribute is changed. The
permission bits do not encode physical addresses or define a full PTE;
the plan is not yet a hardware-enforced address space.

## Checked fresh page-table entry encoding (Part 00066)

The wire/entry ABI is unchanged. Before PMM, the checked encoder takes
MAXPHYADDR from CPUID.80000008H:EAX[7:0] (32–52), NX capability from
CPUID.80000001H:EDX[20], and the active EFER.NXE bit. No NX word is
emitted unless NXE is active and NX is supported. A nonpresent entry is
exactly zero. Present 4 KiB leaves accept only P, P|NX or P|RW|NX;
physical addresses must be 4 KiB aligned and fit the reported width.
Fresh non-leaf links accept only P|RW and a nonzero aligned physical
address. Any extra bits are rejected (PS, U/S, PAT/cache, A/D, global,
software, or reserved bits); no physical bits are silently discarded.
Each planned image word and each already validated inherited table
frame's candidate link word is independently decoded and compared.
FNV-1a digests over little-endian pairs (virtual address, leaf word) and
(table physical address, candidate link word) allow CI to reconstruct
the complete ordered results. The actual live inherited entries are not
decoded by this strict fresh-entry format. This is diagnostic only;
no tables are allocated or modified, no CR3/control transition occurs,
and cache/PAT, memory encryption and hardware-updated A/D are not modeled.
CI-only negative variants substitute an out-of-width address or add PS
to a candidate link, halting before allocation.


## Part 00067 — inactive paging arena

The wire ABI remains v5, 272 bytes. The ninth static boot resource, `page_tables`, is a 4096-byte-aligned array of 64 page-table frames (262144 bytes). Validate complete retention, identity translation, effective supervisor read/write access, planned RW policy, address encoding, disjointness from inherited hierarchy and exclusion from both the page reservation and PMM free-plan perspective before touching it. The entire arena is then explicitly zeroed and every one of its 32768 64-bit slots is read back. The candidate root at the base is not installed; CR3 is unchanged. The recycling API rejects each of the 64 frames and counters remain unchanged. Capacity is fixed, all slots are empty, and there is no user mapping or active address-space transition.


## Part 00068 — detached kernel page hierarchy

The wire ABI remains v5 (272 bytes). Allocate the root at arena frame 0, with children allocated on demand from the bounded prefix of 64 frames. The fresh hierarchy uses the current four- or five-level mode, checked supervisor 4 KiB identity leaves based on image protection ranges, and nonpresent gaps. No physical link is dereferenced: decoding must resolve to an allocated arena index at the expected lower level. Read back every planned page, reject duplicate/unexpected leaf entries, and inspect all arena slots for strict encodings, child ownership, one parent per non-root frame and zero unused slots. Verify counts, plan digest, all-slot digest and unchanged CR3. This is image-only, not an installed address space; device apertures, other RAM, userspace, cache attributes and migration are beyond this part.


## Part 00069 — independent raw hierarchy audit

The wire ABI remains v5 (272 bytes). After builder readback, the raw auditor derives all reachable frames and their virtual prefixes from strict encoded links in the bounded arena; it does not use allocation metadata. It checks every reachable leaf against the validated plan, rejects unexpected/missing pages, physical aliases, illegal encodings, high-half branches, cycles/sharing and empty children, and requires every slot of every unreachable frame to remain zero. Exact counts and ordered digests independently reconcile the written image hierarchy with the builder and CI reference, and CR3 is unchanged. No activated page-table state is inspected by this strict fresh-format audit. Device mappings and cache semantics remain outside the scope.


## Part 00070 — framebuffer mapping prerequisites

Wire ABI remains v5 (272 bytes). The reconstructed framebuffer retains the original trusted GOP aperture size in internal state; the wire still encodes used bytes, not a new aperture field. The page-aligned used span must be wholly within that capture, lower-canonical and physically encodable, bounded to 16384 pages. Check disjointness from retained image, PMM region plan and inherited tables; classify intersecting memory descriptors as reserved or MMIO, otherwise reject, with unlisted GOP pages counted separately. Require identity and effective supervisor RW for each subpage under the inherited hierarchy. Inventory leaf PAT/PWT/PCD selectors, IA32_PAT and CPU cache controls; MTRRs and effective memory type remain unresolved. No new PTEs, MSR writes or CR3 changes. The inactive audit remains image-only.


## Part 00071 — architectural cache-type inventory

Wire ABI remains v5 (272 bytes). After framebuffer ownership and identity validation, read IA32_MTRRCAP, IA32_MTRR_DEF_TYPE, supported fixed registers and bounded variable pairs on the boot processor if CPUID advertises MSR/MTRR. Validate active types, reserved bits, physical width and contiguous aligned valid ranges; ignore payload of invalid pairs. Resolve fixed/default/variable precedence across complete inherited leaf extents. Combine with the retained IA32_PAT entry using a conservative common architectural subset, and only designate a uniform UC/WC candidate with an unchanged single selector. Unresolved/mixed or WB/WP/WT results are not device-map candidates; other aliases, vendor extensions and AP state remain pending. No cache-control or active/inactive table writes.


## Part 00072 — checked device leaf encoding

Wire ABI remains v5 (272 bytes). Separate fresh 4 KiB device-leaf codec admits only present supervisor RW/NX plus explicit PWT/PCD/PAT bits under CPU physical-width, NXE and PAT gates. Preserve the inherited selector only when the previous cache inventory establishes a uniform UC/WC candidate. Verify every detached word against its framebuffer identity address and selector, count and digest; no candidate means skip. Image/table codec strictness is unchanged, and no new mappings or cache controls are installed.


## Part 00073 — detached image and framebuffer hierarchy

Wire ABI remains v5 (272 bytes). After the independent image-only census and uniform UC/WC policy, preflight and append typed 4 KiB device leaves to the static arena. The raw census validates the device interval disjoint from all image ranges including gaps, reconstructs exact virtual/physical identity and selector, counts image permission classes separately, and covers all slots of the complete arena. Unresolved caching skips insertion. No active hierarchy or cache register is changed.


## Part 00074 — inherited framebuffer alias preflight

Wire ABI remains v5 (272 bytes). Read each bounded virtual path through the previously verified inherited table inventory, rather than skipping repeated physical tables. Intersect full physical leaf intervals with the visible device span, resolve selectors and conservative whole-leaf cache types, compare with the detached candidate, and report overlap multiplicity and activation blockers. The inherited root stays active even if a valid additional alias is found. Unverified links, invalid addresses and incomplete traversal fail closed. Global translations, other memory, cache transition sequencing and APs remain unverified.


## Part 00075 — kernel RAM and page-walk cache preflight

Wire ABI remains v5 (272 bytes). Audit complete image identity mappings and the exact detached present leaves for conservative WB/selector-zero compatibility; account for candidate gaps without claiming they are mapped. Resolve each arena page's MTRR type separately from its ordinary leaf PAT and require cache controls and strict zero-cache-bit candidate root/links. The independent all-path inherited overlap scan includes additional virtual aliases and the arena subset. Report RAM, framebuffer and aggregate cache blockers. No activation or hardware cache-control changes; AP, global TLB and transition sequencing remain outstanding.


## Part 00076 — CPU transition prerequisites

Wire ABI remains v5 (272 bytes). Audit live BSP control registers, CPU capabilities, all unique inherited table frames and detached arena global bits. The descriptive TLB sequence is valid only for a non-PCID context with confirmed controls and cache gates; with PGE active, clearing it precedes the proposed CR3 load and restoring the original CR4. Active PCID is deferred even if INVPCID is supported. Actual TLB contents, AP quiescence, live execution continuity and safe recovery are not proven. No CR, EFER, PTE or TLB mutation.


## Part 00077 — execution continuity

Wire ABI remains v5 (272 bytes). Audit actual RIP/RSP, stack headroom and guard canary, live descriptor registers, all registered resources and linked early exception routines in both address spaces. Require actual busy TSS descriptor, exact IST1 and correct unused TSS fields, all 256 live supervisor interrupt gates, expected vector addresses and the correct IST selection. Verify the detached candidate's exact permissions and inherited supervisor access. No hardware control changes or switches. Guard still mapped, recovery trampoline only planned, AP state not proven; activation explicitly blocked.


## Part 00078 — detached BSP guard page

Wire ABI remains v5 (272 bytes). Reserve the same exact BSP stack resource but override its low 4 KiB PE data page to nonpresent in candidate mappings. Validate inherited access and physical reservation, exact candidate raw zero and all 63 adjacent usable RW/NX leaves; verify the canary and unchanged active CR3. PMM rejects recycling the physical guard frame without changing accounting. The current inherited root still maps the page. Recovery trampoline and AP quiescence remain activation blockers.


## Part 00079 — linked recovery dry-run

Wire ABI remains v5 (272 bytes). Separate temporary Win64 trampoline contract: RCX -> 128-byte, 16-byte-aligned read-only record; RDX -> nonoverlapping 64-byte, 16-byte-aligned observation; RAX=1 iff actual CR3 matches the saved CR3. Record consists of sixteen little-endian u64 words: magic VLTRAMP1, version 1, bytes 128, CR0, raw CR3, CR4, EFER, masked control RFLAGS, CS, target root, usable stack floor/top, linked code start/end, blocker mask, FNV-1a over the preceding 120 bytes. Output words: actual CR0, CR3, CR4, entry RSP, return RIP, record pointer, magic, record checksum. Audit executable code and return bytes, buffer separation and exact 40-byte call frame (return address plus home area), with 16 KiB stack headroom. The assembly contains no register-control writes, stack writes, nested calls or jump to detached root. Record lifetime ends with this dry-run; a persistent recovery mechanism and AP-quiescence gate are future requirements.


## Part 00080 — BSP topology gate

Wire ABI remains v5 (272 bytes). Strict MADT census includes all type 0 and type 9 processor entries, checks duplicate UID/ID, reserved flags, bounds and consistent root discovery. Each record has kind, full UID, APIC ID and flags. CPUID leaf 1 and bounded structured topology plus IA32_APIC_BASE and enabled x2APIC ID supply read-only BSP identity evidence. Gate blockers: 1=root discovery, 2=record inventory, 4=APIC/BSP prerequisites, 8=identity disagreement, 16=not exactly one enabled processor record, 32=CPUID capacity or topology disagreement. An online-capable or disabled extra entry blocks eligibility. Single-CPU eligibility is diagnostic only; not AP quiescence or a switch authorization. No hardware controls or AP state are changed.


## Part 00081 — MP Services snapshot

Wire ABI v6, 3384 bytes, with unchanged Win64 entry ABI v1. The entry slot including its state byte and padding is 3392 bytes. The loader calls only the PI MP Services query functions before the first GetMemoryMap; even stale-key retry must never repeat them. The 3112-byte extension retains only counts, caller index, raw EFI error and bounded ID/status records, with a second full record pass and repeated counts/index. The kernel rejects malformed/checksum-corrupt wire data before startup, but an explicitly unavailable/inconsistent firmware snapshot (empty payload) permits inherited-root boot and blocks the MP eligibility gate. Gate bits: 1=unavailable, 2=MADT invalid/count mismatch, 4=ID/enabled mismatch, 8=BSP identity mismatch, 16=unhealthy enabled processor, 32=not sole enabled processor. Combined eligibility additionally requires Part 80 topology eligibility; no transition is authorized. The snapshot describes observations during firmware boot, not atomic post-exit AP quiescence. Refer to the PI protocol definitions in EDK II MpService.h.


## Part 00082 — Internal activation decision (handoff ABI unchanged)

The internal record is not passed across the loader handoff. Its 20 little-endian 64-bit words are: magic VELIXAD1, version 1, bytes 160, CR0, CR3, CR4, EFER, masked RFLAGS, selector/physical-width/depth (bits 0–15/16–23/24–31), target root, last audited arena digest, trampoline receipt, MP receipt, CPU-plan blockers, topology blockers, MP blockers, cache flags (RAM bit 0, framebuffer bit 1), completed audits (paging/guard/continuity/trampoline bits 0–3), combined blockers, and FNV-1a-64 of words 0–18. Low combined bits 0–5 indicate CPU/topology/MP/RAM/framebuffer/incomplete audit respectively; 0x100/0x200/0x400 are unconditional AP-quiescence/durable-recovery/switch-proof blockers in v1. The record is deliberately non-authorizing and stack-local, and integrity is an accidental-corruption check, not an adversarial security claim. The actual hardware root remains inherited. A fresh arena readback and control/descriptor/CPU recheck are required even after record validation.


## Part 00083 — Image-owned recovery storage (handoff ABI unchanged)

One aligned 4096-byte static page, registered as recovery, persists during the kernel lifetime. Its 45 little-endian 64-bit words are VELIXRS1, version 1, bytes 360, own base, generation 1, state 1 (prepared only), trampoline word count 16, activation word count 20, the 16 trampoline and 20 activation words, and FNV-1a-64 of words 0–43. Words 45–510 remain zero; word 511 is VELIXRD1, written last by the single BSP after an initially empty page check. A marker is not authority to switch roots. Validate both nested checksums, matching control words/roots/CPU blockers/trampoline receipt, mandatory deferred activation bits, own address, and complete expected payload. The page's identity mappings and ownership are audited before any volatile access; the PMM cannot recycle it. Repeat full readback before readiness after PMM/heap tests. This stage does not prove atomic publication against concurrent APs, preserve data across reboot, arm recovery, switch stacks, or write CR3.

Part 00084: no handoff ABI change. The kernel reserves an independent static 64 KiB recovery stack (4 KiB low guard plus 60 KiB usable). Its geometry is audited but not yet part of the durable recovery record, and neither RSP nor CR3 is switched.

Part 00085: the UEFI handoff remains unchanged. Recovery slot v2 uses magic VELIXRS2/version 2, bytes 392, 49 words. Words 0–43 retain the former header and nested records; 44–47 bind recovery stack base, usable floor, top and entry RSP; word 48 is FNV-1a-64 of words 0–47; words 49–510 are zero; word 511 is VELIXRD2. A separate 80-byte BSP observation records original RSP, pre-switch CR3, actual leaf entry RSP, return address, stored checksum, leaf CR3, restored RSP, post-return CR3, checksum home-space readback and original RFLAGS. No CR writes or armed recovery state.

Part 00086: no handoff or recovery-page ABI change. Separate temporary preflight record VLXSWP01 is 50 little-endian u64 words (400 bytes): header 0–2; control state 3–8; target, policy CR4 view, actual/view CPU blockers, activation checksum/blockers, recovery checksum, candidate digest, inherited digest, PAT, MTRR read digest 9–19; linked code bounds/hash 20–24; recovery geometry 25–28; slot/observation address 29–30; actual sample 31–40; frame readback 41–45; aggregate blockers, modeled forward count, prefix/rollback trace digest 46–48; FNV-1a checksum 49. All three deferred blockers remain mandatory; model actions are never executed.


Part 00087: no loader handoff or recovery slot ABI change. The 98-byte locked leaf is a private linked instruction interval only, not a callable API. Proposed Win64 registers: RCX=inherited CR3, RDX=detached CR3, R8=actual expected CR4; RAX/R9 volatile. Entry immediately rejects; the body is never entered. If eventually unlocked, its prechecks precede the two CR3 writes and the register-only sample between them. The original root is restored before a normal return (1 for matching sample, 0 for rejected/mismatching sample). Unexpected restore triggers UD2; recovery is not implemented. Audit code, exact offsets and prospective recovery stack frame including PUSHFQ; no invocation. Combined executor gate retains VLXSWP01 blockers, adds 0x4000 for unsupported root/control/model shape and unconditional 0x8000 for the execution lock.
