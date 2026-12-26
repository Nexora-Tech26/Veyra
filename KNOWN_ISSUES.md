Fixed 128 KiB firmware map buffer. No interrupt handlers, allocator or physical hardware testing. No Secure Boot signing.
No display on firmware without a supported linear GOP framebuffer. CPU vendor comes from CPUID. Free MiB excludes reserved memory.
Only descriptor version 1 is supported. Overlap detection is quadratic in the bounded descriptor count. BootInfo is not a stable ABI for external loaders.
