Run ./boot.sh. The test watches the guest serial file for a complete VEYRA_KERNEL_BOOT_OK line, rejects panic and boot errors, and stops QEMU after success or about 30 seconds. Panic handling has not been fault-tested.
Part 00002 requires both framebuffer and boot markers, then verifies a QEMU screendump for the accent and five text regions. Inspect out/screen.png. For a repeatability check, compare out/SHA256SUMS after two clean builds on the same host.
Run rustc --edition 2021 --test src/boot.rs -o /tmp/boot-tests && /tmp/boot-tests. The ISO smoke test also requires VEYRA_BOOTINFO_V1_OK.
Run rustc --edition 2021 --test src/logger.rs -o /tmp/log-tests && /tmp/log-tests. The visual boot test verifies level and source fields in serial.log.
Run ./boot.sh, then ./boot.sh --test-panic, ./boot.sh --test-ud and ./boot.sh --test-bp. Each negative test requires the corresponding serial report and screen regions. Temporary test images are deleted, leaving PNG and log evidence in out/.
After the default 256 MiB ./boot.sh run, use bash memory-test.sh to compare free page counts with 512 MiB. The normal log and PNG remain the 256 MiB results.
Run rustc --edition 2021 --test src/screen.rs -o /tmp/screen-tests && /tmp/screen-tests. The normal QEMU test samples three disc centers and their surrounding background.
Part 00008 tests printable ASCII coverage, scaled multiline layout, wrapping, fallback and edge clipping in the screen test suite.
