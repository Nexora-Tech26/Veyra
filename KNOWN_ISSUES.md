Fixed 128 KiB firmware map buffer. No physical allocator or physical hardware testing. No Secure Boot signing.
No display on firmware without a supported linear GOP framebuffer. CPU vendor comes from CPUID. Free MiB excludes reserved memory.
Only descriptor version 1 is supported. BootInfo is not a stable ABI for external loaders.
No dedicated exception stack or recovery. Other exception vectors are absent and can triple fault. The on-screen message is clipped to the display and uses a limited font. Check COM1 for the full diagnostic.
