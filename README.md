# Veyra — Part 00065 / Kernel image protection plan
An experimental Rust kernel for 64-bit AMD64 UEFI. Download the Veyra-Part00065-AMD64 artifact from Actions, unzip it and mount the ISO as a virtual DVD. Use UEFI, Secure Boot off, 256 MiB RAM and an enabled standard VGA adapter in QEMU.

The unified boot dashboard displays seven initialization stages, CPU, RAM, board and BIOS information from SMBIOS and the results of startup checks. The final dashboard stays on screen as the CPU halts. There is no shell or installer yet. For a local test see BUILD.md.
Part 00003 introduces BootInfo v1 and reports the number of UEFI memory descriptors on screen.
Part 00004 emits [LEVEL] [source] messages on COM1 at 115200 baud, 8N1. The Actions archive includes serial.log. The screen remains a summary.
Part 00005 adds a fatal diagnostics screen. The default ISO boots normally. Fault injection is restricted to separate test builds.
Part 00006 displays the largest contiguous conventional region in MiB. COM1 reports page counts. Reserved addresses and MMIO may span holes outside installed RAM. Do not sum them to estimate physical RAM.
Part 00007 shows pixel format, pitch in pixels and three color samples on the boot screen.
Part 00008 adds mixed-case boot text and two lines per panic detail field. Use COM1 for the full text.

Part 00009 introduces the Velix diagnostic dashboard.

Part 00010: ISO checksum, El Torito and embedded EFI verification.

Part 00011: CPUID model and feature reporting, including AVX OS state.

Part 00012: read-only control register and EFER diagnostics.

Part 00013: GDT, IDT and segment register diagnostics.

Part 00014: all 256 IDT entries populated with fatal handlers; no interrupt return yet.

Part 00015: CR2 and page-fault flags, selector exception error decoding.

Part 00016: stack register diagnostics, reserved emergency stack and TSS layout; IST not activated.

Part 00017: kernel GDT, loaded TSS and IST1 for double fault.

Part 00018: CPUID APIC detection, APIC base MSR diagnostics and legacy PIC masking. IRQ delivery remains disabled.

Part 00019: stable CMOS RTC samples, BCD and 12-hour conversion, raw TSC diagnostics. Century and timezone not inferred.

Part 00020: monotonic TSC API, CPUID 0x15 frequency discovery and nondecreasing nanosecond conversion; unavailable frequency disables nanosecond API.

Part 00021 builds a sorted plan of up to 256 merged conventional RAM ranges above the first MiB. Runtime pages are excluded. COM1 reports candidate pages only. No allocations yet.

Part 00022 reserves two 4 KiB frames at boot using a forward-only physical allocator. No mapping, writes or recycling yet.

Part 00023 adds alloc_page and free_page. Up to 256 returned pages can await reuse. A full stack rejects the return without changing ownership. Invalid and duplicate returns are rejected.

Part 00024 shows physical page usage and successful allocation and release counts. The host stress test cycles 256 pages 128 times. UEFI values describe the original handoff.

Part 00025 inspects code and stack mappings through CR3 under the inherited UEFI identity map. COM1 reports virtual and physical addresses, leaf size and level count. No page tables are modified.

Part 00026 adds a 64 KiB boot heap backed by the kernel image. Aligned allocations consume padding. Blocks live until reboot. No individual free or automatic growth. COM1 reports the read/write and capacity checks.

Part 00027 checks 64 heap blocks across 256 frame recycling cycles at boot. Host tests exhaust 32 heaps with guard bytes and mixed alignments. Physical frames are tracked by address only.

Part 00028 filters protected and specific-purpose RAM, checks the initial two-page reservation and verifies frame and heap accounting before boot completion. COM1 error codes include LOW_MEMORY and MEMORY_ACCOUNTING.

Part 00029 checks boot order from exception setup through platform, map, frames, heap, memory verification and display probe. The COM1 init report distinguishes completed probes from optional capabilities.

## Part 00030 / Velix Milestone 1

The AMD64 UEFI dashboard combines CPU, framebuffer, BootInfo, physical frames, heap and paging diagnostics. COM1 includes RTC, TSC, descriptor tables, IRQ masks, exceptions and the seven-stage report. The M1 marker records completion of initialization, including optional probes. CI requires both mappings and a working display at 256, 384 and 512 MiB and tests panic, invalid opcode and breakpoint separately.

This is a boot diagnostic milestone. It halts after startup. Paging remains read-only, the heap is fixed at 64 KiB and IRQ delivery is disabled. Next focus is boot handoff robustness.

Part 00031 requires UEFI 2.x or newer. The stub validates table signatures, minimum sizes and required service pointers. Internal BootInfo v2 adds firmware revision, successful ExitBootServices attempt and a non-cryptographic memory map checksum. This detects accidental corruption only.

Part 00032 captures firmware vendor and raw vendor revision before ExitBootServices. COM1 includes the configuration table count. The dashboard shows up to 18 characters of the 64-unit printable ASCII snapshot. Other characters become question marks. Configuration array alignment and extent arithmetic are checked without parsing individual entries.

Part 00033 scans up to 4096 EFI configuration entries before firmware exit. BootInfo retains the preferred non-null ACPI and SMBIOS addresses. COM1 reports GUID families, not parsed table revisions. Entry points are not dereferenced yet.

Part 00034 verifies RSDP signature, length and applicable checksums within one readable firmware descriptor (up to 256 bytes). COM1 reports RSDP revision and root addresses. Root tables themselves are not parsed. A failed probe logs a warning and boot continues.

Part 00035 scans both root directories when present. COM1 lists APIC (MADT), FACP (FADT) and HPET addresses after SDT checksum checks. Each table must fit one allowed descriptor and 64 KiB. Each root supports up to 256 entries. Device configuration remains unchanged.

Part 00036 reports enabled Local APIC and x2APIC IDs plus I/O APIC IDs, addresses and GSI bases. CI checks one and four virtual CPUs. Secondary processors are not started.

Part 00037 reads FADT flags, SCI, PM1 control descriptors or hardware-reduced sleep descriptors and optional reset metadata. COM1 only. No power registers are accessed or written.

Part 00038 decodes the first valid HPET descriptor from ACPI. COM1 reports the MMIO base, comparator count, counter width, vendor, block number, legacy capability and minimum periodic tick. No timer registers are accessed. Frequency and elapsed time are not inferred from the ACPI minimum tick.

Part 00039 validates SMBIOS 2.x and 3.x entry points and scans up to 1 MiB within one firmware descriptor for the Type 1 system manufacturer. COM1 prints up to 64 sanitized bytes. Next is Type 2 baseboard identification.

Part 00040 reads SMBIOS Type 2 manufacturer, product and version independently. Missing fields are reported on COM1. The 384 MiB QEMU test injects VelixLab TestBoard RevB. Next is Type 17 memory device discovery.

Part 00041 reports SMBIOS Type 17 capacity, memory technology and advertised speed on COM1. None means unavailable, zero capacity denotes an empty slot. The 384 MiB fixture supplies 3200 MT/s. Next is Type 16 physical memory arrays.

Part 00042 reads SMBIOS Type 16 legacy and extended capacities, device counts and firmware-reported error correction per array. Slot counts include occupied devices. Next is linking Type 17 modules to Type 16 handles.

Part 00043 joins Type 17 devices to up to 32 Type 16 arrays by handle. Only explicit zeros count as empty. Inconsistent or incomplete system records suppress the total. Next is SMBIOS Type 4 processor identification.

Part 00044 reads SMBIOS Type 4 populated sockets, vendor, version, core and thread counts and firmware-reported MHz. The 384 MiB fixture supplies VelixLab TestCPU. Next is Type 0 BIOS identification.

Part 00045 reads SMBIOS Type 0 vendor, version, release date and firmware declarations for PCI, ACPI and UEFI. COM1 prints None for unavailable flags. These declarations are independent of active boot mode. Part 00046 will present hardware information on screen.

Part 00046 shows the first populated processor, system RAM total, first device speed, board and BIOS. Missing fields read "Not reported". Long labels are shortened to fit. Detailed diagnostics remain on COM1. Next is Part 00047 kernel startup timing.

Part 00047 records TSC intervals at all seven boot stage boundaries, beginning after ExitBootServices and ending after the initial diagnostic frame and framebuffer log. COM1 reports deltas, total ticks, discovered CPUID.15H frequency and nanoseconds when available. The final screen footer displays milliseconds or millions of raw ticks. These readings include serial diagnostics and exclude firmware startup and the final timing report. Unknown frequency is never guessed. Missing or backward timestamps suppress timing without failing the boot. Part 00048 introduces visual boot progress.

Part 00048 draws a live progress panel after installing fault handlers. Each completed stage advances the same ordered state machine used for timing, and COM1 reports all transitions even without graphics. The hardware dashboard receives a full progress bar after display checking. The count is stage-based, not a time estimate; updates may pass too quickly to see on fast machines. Timing includes progress drawing. Next is Part 00049 boot handoff stabilization.

Part 00049 validates the final memory-map descriptor layout before ExitBootServices and captures its checksum before the call. After a successful exit the kernel independently checks the same receipt. An invalid map key is the only retriable exit error, with a fresh map on every attempt and a three-attempt limit. A separate CI-only image intentionally supplies a wrong key on its first attempt, verifies actual OVMF rejection and boots on the second attempt; the published ISO does not inject errors. The preallocated buffer remains limited to 128 KiB and only descriptor version 1 is supported. Part 00050 completes Milestone 2: extended boot startup.

Part 00050 completes Milestone 2. Live startup and the final diagnostic dashboard share a header, seven stage indicators and progress bar. The final report displays UEFI exit attempts, verified memory and remaining physical pages, the two paging translations and PIC masking. BOOT READY requires seven checked stages, memory verification, both mappings, a supported display and masked PIC. An incomplete optional check produces CHECK WARNINGS (degraded); mandatory memory failures still halt. Timing covers initialization through the first diagnostic frame, not the final report. COM1 logs the same report. This is a diagnostic boot milestone, not an interactive shell, production readiness or a new firmware loader. Next is Part 00051: establish an explicit firmware-loader/kernel handoff contract as the first step toward a separate UEFI bootloader.

Part 00051 introduces a canonical little-endian 48-byte loader handoff ABI (magic VELIXHOF, ABI version 1) describing the final UEFI memory map, its checksum, firmware revision and exit attempt. The kernel decodes and validates the bytes and map before constructing BootInfo v2; it checks map ranges later as before. Unknown versions, flags, reserved fields, invalid layout and checksum mismatches are rejected. A separate CI-only image corrupts the ABI version after successful ExitBootServices and must stop before startup progress. See BOOT-ABI.md for the layout and limitations. Part 00052 will add explicit physical memory-map address and ownership/bounds metadata to prepare for removing the Rust slice from the boundary.

Part 00052 extends the canonical handoff to ABI v2 (64 bytes), with an explicit identity-mapped memory-map address, capacity and ownership value for retained image storage. The kernel obtains its known static backing directly rather than accepting a Rust slice from the loader. It matches address and capacity against that backing without dereferencing any wire pointer, validates the used prefix checksum and checks the entire backing is covered by LoaderCode/LoaderData descriptors before the physical allocator is created. The negative address test corrupts an aligned address and must halt before progress; the older version rejection remains tested. A standalone loader is still not implemented. Next is Part 00053: encode the captured firmware and ACPI/SMBIOS directory metadata in the handoff contract.

Part 00053 extends the handoff to ABI v3 (176 bytes). The 112-byte firmware extension includes firmware revision, table count, bounded sanitized vendor string, ACPI/SMBIOS directory versions and addresses, and its own FNV-1a checksum. The kernel reconstructs the firmware snapshot from wire bytes instead of receiving a Rust struct from the loader. It rejects invalid version/address pairs, unknown flags, inconsistent length/truncation, invalid characters, nonzero padding and checksum mismatches. The separate CI test corrupts the firmware checksum input and must halt before startup. Firmware pointers are not dereferenced by this decoder; the existing ACPI/SMBIOS parsers still validate their target ranges and structures. Next is Part 00054: encode framebuffer geometry and pixel-format information in the handoff and reconstruct the screen from validated metadata.

Part 00054 extends the handoff to ABI v4 (240 bytes), encoding an optional framebuffer in a 64-byte extension: base address, exact used byte extent, width, height, pitch, bytes per pixel, format and RGB masks. The kernel reconstructs the screen only after checking the checksum, format, geometry, reserved bytes and equality to the trusted local GOP capture. No native screen argument crosses the entry boundary; an absent framebuffer has an all-zero encoding. The same-image capture remains the trust anchor for the writable aperture, so this is not yet a standalone UEFI loader. Normal CI compares the reconstructed geometry and format with the QEMU screenshot, and a negative image corrupts width and must halt before startup. Next is Part 00055: define a dedicated loader-to-kernel entry boundary with explicit ABI and storage lifetime.

Part 00055 separates firmware-facing code into src/loader.rs and introduces the explicit, non-returning AMD64 Win64 entry point velix_entry(address, size, version). The independent entry ABI v1 carries only three 64-bit integers; the v4 240-byte wire packet remains unchanged. A 16-byte-aligned, one-shot storage publishes the packet with release ordering, validates the incoming address/length/version before reading only the known local storage, and permits exactly one acquire/consumption. The kernel checks the packet extent is retained LoaderCode/LoaderData memory. CI exercises duplicate publication/consumption, concurrent receivers, wrong version/address/length, and real QEMU negative entry address and size cases. This is a fixed same-image boundary, not a separately loaded kernel binary. Next is Part 00056: introduce a dedicated kernel-owned entry stack with bounded range and alignment checks.

Part 00056 allocates a page-aligned static 256 KiB BSP entry stack (252 KiB usable, low 4 KiB software canary). Before switching, the loader checks the final verified map covers the entire image-owned range and rejects incorrect stack tops or overlap with the old RSP. The non-returning AMD64 trampoline clears IF/DF, switches RSP, clears RBP and reserves Win64 shadow space before calling velix_entry. The kernel checks live RSP bounds and 16-byte body alignment and the complete canary at entry and before readiness; it also translates all 64 pages using the inherited page tables before physical allocation. CI boots with the dedicated stack, checks addresses and non-overlap with retained map and packet, and exercises wrong top alignment and deliberate canary corruption. The low page is still mapped, so this is not hardware overflow protection. Next is Part 00057: record a complete boot-resources layout (kernel stack, map, packet and heap) and reject range overlaps before allocation.

Part 00057 introduces a fixed boot-resource registry of eight exact byte extents: full map backing, full entry slot including atomic state and padding, BSP stack including canary, early heap, emergency stack, IDT, GDT and TSS. It rejects zero addresses/sizes, misalignment, arithmetic overflow, duplicate kinds and any byte overlap, and checks every extent is retained image memory before startup progress. After BootInfo validates the final memory map, the registry checks the whole physical free-page plan against the live extents, rejecting rather than clipping a conflicting plan before either allocator issues memory. Normal CI cross-checks actual addresses, sizes and counts; separate QEMU images inject overlapping heap metadata and a false free page within the kernel stack. This does not inventory all EFI image sections, firmware tables, MMIO or framebuffer/device memory and does not create hardware protection. Next is Part 00058: derive a sorted, merged page-granular reservation inventory from the registered boot objects and report unique protected page counts.

Part 00058 rounds the eight retained object extents outward to 4 KiB pages, sorts them and merges touching or overlapping page intervals in a fixed-capacity reservation inventory. It independently verifies coverage of the entire merged extents in LoaderCode/LoaderData, checks that the PMM free plan has no reserved-page intersections, and reports unique page count, duplicate claims, reserved bytes and slack. The first allocated pair is checked against the inventory and the real frame recycling API must reject a reserved address without changing its counters. CI reconstructs the page union from runtime object addresses and a separate negative build injects an otherwise well-formed conflict only into the page-reservation check. The inventory covers the eight known static objects and does not reclaim or remap memory; the rest of the EFI image is still excluded by UEFI memory types. Next is Part 00059: validate and reserve the complete loaded EFI image extent via UEFI Loaded Image Protocol, including executable code and static data outside the eight-object inventory.

Part 00059 obtains the EFI Loaded Image Protocol through HandleProtocol on the live image handle, before the final memory-map request. The extent is encoded in the new ABI v5 (272 bytes); the kernel validates its integrity, full rounded LoaderCode/LoaderData coverage, both actual entry addresses and containment of all eight registered resources. The full image page interval is independently excluded from the free plan, including code, headers and data outside the earlier object inventory. CI compares the reported size with PE SizeOfImage, tests a corrupted image extension and injects a false free page at the image base. The normal image does not inject faults. This maintains a same-image loader and does not change paging permissions, reclaim EFI memory or parse PE sections at runtime. Next is Part 00060: validate identity mappings across the entire loaded image with the inherited AMD64 page tables before issuing physical frames.

Part 00060 walks the currently active AMD64 page tables from CR3 to verify each 4 KiB subpage of the full retained EFI image before the physical frame allocator is created. The same range checker verifies the dedicated stack. It rejects missing translations, non-identity aliases and unsupported leaf sizes; the two individual code/stack sample translations count as ready only when identity-mapped. Logs distinguish the number of checked subpages backed by 4 KiB, 2 MiB and 1 GiB leaves in four- or five-level paging. The reader permits aligned complete 8-byte entries only inside the validated RAM descriptors. CI checks the counts against PE SizeOfImage and tests a lost or aliased translation at the last image page using injected lookup results, not changes to active page tables. This remains a read-only inspection using the inherited direct physical-address access assumption; it does not prove permissions or establish new mappings. Next is Part 00061: record and deduplicate the physical page-table frames traversed for the image, and check their ownership and exclusion from physical allocation.

Part 00061 records the actual physical page-table frames read while translating every image subpage. A fixed 256-entry sorted inventory deduplicates frames and counts entry reads independently. Every table read must lie in a complete UEFI LoaderCode/Data, BootServicesCode/Data or RuntimeServicesCode/Data frame, never conventional memory; the inventory contains CR3, does not overlap the loaded image, and must be excluded from the complete physical free plan before allocation. The initial allocated frames are checked and the real recycler rejects each recorded page without changing counters. CI compares the read count with the leaf sizes and paging depth, and uses isolated builds to inject an unowned root and a false free-plan claim for the root; no active page tables are modified. This covers the table paths needed for the image, not all branches of the active hierarchy. Next is Part 00062: perform a bounded traversal of all present branches of the inherited hierarchy, accounting for shared table frames and excluding every reachable table frame from physical allocation.

Part 00062 scans all reachable present branches of the inherited CR3 hierarchy, including paths not used by the image. Each owned table frame is scanned at most once (512 slots); same-level sharing is counted, while cross-level reuse including recursive mappings, illegal large-page entries, unreadable frames and exceeding the fixed 8192-frame static inventory limit reject boot. Leaf targets are never dereferenced or counted as table frames. The complete census must contain the previously validated image-path frames, remain outside the image and outside the free plan, and every detected frame is rejected by the recycler without modifying counters. CI cross-checks the slots/links/leaves accounting, injects an illegal root entry and a free-plan claim for a real table outside the image paths. This is a conservative read-only census, not a full architectural page-table validator or a new address space. Next is Part 00063: audit effective read/write, user/supervisor and execute-disable permissions of every loaded-image subpage through all levels of the inherited hierarchy.


Part 00063 audits every 4 KiB image subpage before physical allocation. It combines R/W and U/S by intersection and NX by union along all paging levels, then accounts for CR0.WP, EFER.NXE, CR4.SMEP/SMAP and RFLAGS.AC for ordinary supervisor access. Enabled protection keys are conservatively unsupported. It checks executable access to both real entry-point pages and read/write access to the full dedicated stack and early heap; logs count page permissions including writable+executable pages without enforcing W^X. Separate QEMU test builds substitute an NX kernel-entry lookup and a read-only stack lookup and stop before PMM, without changing page tables. The ABI is unchanged. This is not a full architectural permission validator or a new protected address space. Next is Part 00064: inventory the loaded PE sections and compare the expected section access roles with the inherited image mappings.


Part 00064 parses a bounded private copy of the loaded PE32+ AMD64 EFI header only after verifying the header page's read access. The parser checks signatures, image extent, EFI subsystem, page/file alignment, bounded section table, sorted non-overlapping page extents and section R/W/X flags (no declared W+X). It derives each section's rounded span from the maximum of VirtualSize and SizeOfRawData, including zero-filled static data, while entry points and the eight live resources must fit their exact virtual code/data extents. It reports expected RX, R, RW, header and gap roles and compares each image subpage against modeled inherited supervisor access plus the U/S bit; missing required access stops boot, surplus permissions are diagnostic. CI independently parses the real BOOTX64.EFI file to cross-check the inventory and counts, and injects an overlap or read-only data flag into a private header copy. No firmware memory or page tables are changed. This parser deliberately supports only this bounded page-aligned PE32+ image style, not arbitrary PE binaries, and does not enforce least privilege. Next is Part 00065: construct and validate a page-granular protection plan for the image, merging adjacent equal roles and retaining the exact section and resource coverage.


Part 00065 constructs a fixed-capacity page-granular protection plan for the complete retained image. It coalesces adjacent pages with identical target permissions: executable read-only code (RX), non-executable read-only data and headers (RO), non-executable writable data (RW), and nonpresent gaps. Every target is supervisor-only and no writable target is executable. The plan independently replays the PE page roles, checks sorted complete coverage without redundant intervals, checks both entry points and the full exact extents of all eight retained boot resources, and emits the proposed 4 KiB leaf permission bits without physical addresses or cache flags. CI reconstructs the plan from the actual PE binary and checks separate synthetic plan variants for a hole and a wrong writable-data role. Neither variant nor normal boot writes page tables. The current WP/NXE state is reported; enforcement requires a suitable new hierarchy (including ancestor permission bits), hardware support and a safe transition. Next is Part 00066: design and unit-test checked AMD64 page-table entry encoding for an inactive kernel-owned hierarchy, including address masks, alignment, leaf permissions and non-leaf restrictions.
