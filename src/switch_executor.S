# Fixed x86-64 instruction encodings. Each line is one complete instruction.
# Win64 RCX=old root, RDX=target root, R8=expected CR4; R9/RAX volatile.
# Entry is physically locked to reject. No caller or enabled route to the body.
# No data-memory accesses, calls, or branches between the two CR3 writes.
.text
.global velix_switch_start,velix_switch_body,velix_switch_load,velix_switch_sample,velix_switch_restore,velix_switch_restored,velix_switch_reject,velix_switch_trap,velix_switch_end
velix_switch_start:
    .byte 0xeb,0x58 # jmp velix_switch_reject
velix_switch_body:
    .byte 0x48,0x85,0xd2 # test rdx,rdx
    .byte 0x74,0x53 # jz velix_switch_reject
    .byte 0xf7,0xc2,0xff,0x0f,0x00,0x00 # test edx,0xfff
    .byte 0x75,0x4b # jnz velix_switch_reject
    .byte 0x48,0x39,0xd1 # cmp rcx,rdx
    .byte 0x74,0x46 # je velix_switch_reject
    .byte 0x0f,0x20,0xd8 # mov rax,cr3
    .byte 0x48,0x39,0xc8 # cmp rax,rcx
    .byte 0x75,0x3e # jne velix_switch_reject
    .byte 0xf7,0xc1,0xff,0x0f,0x00,0x00 # test ecx,0xfff
    .byte 0x75,0x36 # jne velix_switch_reject
    .byte 0x0f,0x20,0xe0 # mov rax,cr4
    .byte 0x4c,0x39,0xc0 # cmp rax,r8
    .byte 0x75,0x2e # jne velix_switch_reject
    .byte 0xa9,0x80,0x00,0xc2,0x01 # test eax,0x1c20080
    .byte 0x75,0x27 # jne velix_switch_reject
    .byte 0x9c # pushfq
    .byte 0x58 # pop rax
    .byte 0xa9,0x00,0x73,0x06,0x00 # test eax,0x67300
    .byte 0x75,0x1e # jne velix_switch_reject
velix_switch_load:
    .byte 0x0f,0x22,0xda # mov cr3,rdx
velix_switch_sample:
    .byte 0x41,0x0f,0x20,0xd9 # mov r9,cr3
velix_switch_restore:
    .byte 0x0f,0x22,0xd9 # mov cr3,rcx
velix_switch_restored:
    .byte 0x0f,0x20,0xd8 # mov rax,cr3
    .byte 0x48,0x39,0xc8 # cmp rax,rcx
    .byte 0x75,0x12 # jne velix_switch_trap
    .byte 0xb8,0x00,0x00,0x00,0x00 # mov eax,0
    .byte 0x49,0x39,0xd1 # cmp r9,rdx
    .byte 0x0f,0x94,0xc0 # sete al
    .byte 0xc3 # ret
velix_switch_reject:
    .byte 0xb8,0x00,0x00,0x00,0x00 # mov eax,0
    .byte 0xc3 # ret
velix_switch_trap:
    .byte 0x0f,0x0b # ud2
velix_switch_end:
