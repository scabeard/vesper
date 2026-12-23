; ============================================================================
; Virtual ESP VM State Management
; Handles VM initialization, state saving/restoring, and evasion features
; ============================================================================

bits 64
section .text

; ============================================================================
; Include configuration
; ============================================================================
%include "config/isa_config.asm"
%include "config/vm_config.asm"
%include "data/externs.asm"

extern vm_print_formatted

; ============================================================================
; VM State Management Functions
; ============================================================================

; Initialize VM state with evasion parameters
; Input: None
; Output: None (modifies vm_state_data)
vm_init_state:
    push rbp
    mov rbp, rsp
    
    ; Set magic number for VM identification
    mov rax, 0xDEADBEEFCAFEBABE
    mov [vm_state_data + vm_state.magic], rax
    
    ; Initialize program counter to code segment start
    mov rax, SEG_CODE_START
    mov [vm_state_data + vm_state.pc], rax
    
    ; Initialize stack pointer to stack segment end
    mov rax, SEG_STACK_END
    mov [vm_state_data + vm_state.sp], rax
    mov [vm_state_data + vm_state.bp], rax
    
    ; Clear status flags
    xor rax, rax
    mov [vm_state_data + vm_state.flags], rax
    mov [vm_state_data + vm_state.cycles], rax
    mov [vm_state_data + vm_state.steps], rax
    
    ; Set default configuration (evasion-focused)
    mov byte [vm_state_data + vm_state.debug_mode], 0
    mov byte [vm_state_data + vm_state.poly_mode], 0    ; Polymorphic mode off for deterministic demo runs
    mov byte [vm_state_data + vm_state.evasion_level], EVASION_HIGH
    mov byte [vm_state_data + vm_state.malware_level], 100
    mov byte [vm_state_data + vm_state.last_opcode], 0xFF
    mov byte [vm_state_data + vm_state.running], 1     ; VM is running
    
    ; Initialize registers to zero
    lea rdi, [vm_state_data + vm_state.registers]
    mov rcx, 16
    xor rax, rax
    rep stosq
    
    ; Initialize memory protection map
    call vm_init_memory_map
    
    ; Initialize polymorphic opcode mappings
    call vm_init_polymorphic_mappings
    
    ; Seed random number generator for evasion
    call vm_seed_random
    
    pop rbp
    ret

; Save VM state for checkpointing (evasion technique)
; Input: None
; Output: None
global vm_save_state
vm_save_state:
    push rbp
    mov rbp, rsp
    
    ; Create a checkpoint of current VM state
    ; This can be used for rollback if detection is triggered
    
    ; Save current state to a backup location
    lea rsi, [vm_state_data]
    lea rdi, [vm_state_backup]
    mov rcx, vm_state_size
    rep movsb
    
    pop rbp
    ret

; Restore VM state from checkpoint
; Input: None
; Output: None
global vm_restore_state
vm_restore_state:
    push rbp
    mov rbp, rsp
    
    ; Restore from backup state
    lea rsi, [vm_state_backup]
    lea rdi, [vm_state_data]
    mov rcx, vm_state_size
    rep movsb
    
    pop rbp
    ret

; Check if debug environment is detected
; Input: None
; Output: RAX = 1 if debug detected, 0 otherwise
vm_check_debug:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx
    
    xor rax, rax
    
    ; Check debug mode flag first
    cmp byte [vm_state_data + vm_state.debug_mode], 1
    je .debug_detected
    
    ; Timing-based debug detection
    rdtsc
    mov rbx, rax
    ; Execute some instructions
    xor rcx, rcx
    mov rcx, 1000
.loop1:
    dec rcx
    jnz .loop1
    
    rdtsc
    sub rax, rbx
    
    ; If too many cycles, might be debugged
    cmp rax, 4096
    jg .debug_detected
    
    ; Check for single-stepping (trap flag)
    pushfq
    pop rax
    test rax, 256  ; Trap flag (0x100 = 256)
    jnz .debug_detected
    
    ; Check for hardware breakpoints (DR registers)
    ; Note: Direct debug register access may not be available in all contexts
    ; mov rax, dr0
    ; or rax, dr1
    ; or rax, dr2
    ; or rax, dr3
    ; jnz .debug_detected
    
    ; Check for software breakpoints (0xCC bytes in code)
    call vm_check_software_breakpoints
    
    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret
    
.debug_detected:
    mov rax, 1
    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret

; Check for sandbox environment
; Input: None
; Output: RAX = 1 if sandbox detected, 0 otherwise
vm_check_sandbox:
    push rbp
    mov rbp, rsp

    xor rax, rax

    ; Check for common sandbox artifacts
    ; This is a simplified check - real implementation would be more sophisticated
    ;
    ; Fixed: query the hypervisor vendor leaf (0x40000000) instead of the
    ; bare-metal vendor leaf - GenuineIntel/AuthenticAMD are physical CPUs,
    ; not sandboxes. Only known hypervisor signatures are flagged.

    mov eax, 0x40000000
    cpuid

    cmp ebx, 'KVMK'  ; KVM ("KVMKVMKVM")
    je .sandbox_detected
    cmp ebx, 'Micr'  ; Hyper-V ("Microsoft Hv")
    je .sandbox_detected
    cmp ebx, 'VMwa'  ; VMware ("VMwareVMware")
    je .sandbox_detected
    cmp ebx, 'XenV'  ; Xen ("XenVMMXenVMM")
    je .sandbox_detected
    cmp ebx, 'VBox'  ; VirtualBox ("VBoxVBoxVBox")
    je .sandbox_detected
    cmp ebx, 'prl '  ; Parallels ("prl hyperv")
    je .sandbox_detected

    jmp .no_sandbox

.sandbox_detected:
    mov rax, 1

.no_sandbox:
    pop rbp
    ret

; Activate evasion mode
; Input: None
; Output: None
vm_activate_evasion:
    push rbp
    mov rbp, rsp

    ; Increase evasion level (capped at EVASION_MAXIMUM)
    mov al, [vm_state_data + vm_state.evasion_level]
    cmp al, EVASION_MAXIMUM
    jge .already_max

    add al, 32
    cmp al, EVASION_MAXIMUM
    jle .level_ok
    mov al, EVASION_MAXIMUM
.level_ok:
    mov [vm_state_data + vm_state.evasion_level], al

    ; Notify once per escalation via the host bridge
    movzx rax, al
    push rax
    push dword MSG_EVASION_RAISED
    call vm_print_formatted
    add rsp, 16

    ; NOTE: polymorphic shuffling and memory encryption are activated on
    ; demand through the evasion opcode range (0x80-0x8D). Applying them
    ; automatically here would corrupt the program currently executing.

.already_max:
    pop rbp
    ret

; ============================================================================
; Memory Management
; ============================================================================

; Initialize memory protection map
vm_init_memory_map:
    push rbp
    mov rbp, rsp
    
    ; Initialize all memory as read/write
    lea rdi, [vm_state_data + vm_state.memory_map]
    mov rcx, 256
    mov al, 3
    rep stosb
    
    ; Set specific protections for each segment using numeric values
    ; Code segment: MEM_READ | MEM_EXECUTE = 1 | 4 = 5
    mov al, 5
    mov [vm_state_data + vm_state.memory_map + (SEG_CODE_START >> 8)], al
    
    ; Data segment: MEM_READ | MEM_WRITE = 1 | 2 = 3
    mov al, 3
    mov [vm_state_data + vm_state.memory_map + (SEG_DATA_START >> 8)], al
    
    ; Stack segment: MEM_READ | MEM_WRITE | MEM_EXECUTE = 1 | 2 | 4 = 7
    mov al, 7
    mov [vm_state_data + vm_state.memory_map + (SEG_STACK_START >> 8)], al
    
    ; Heap segment: MEM_READ | MEM_WRITE = 1 | 2 = 3
    mov al, 3
    mov [vm_state_data + vm_state.memory_map + (SEG_HEAP_START >> 8)], al
    
    ; I/O segment: MEM_READ | MEM_WRITE = 1 | 2 = 3
    mov al, 3
    mov [vm_state_data + vm_state.memory_map + (SEG_IO_START >> 8)], al
    
    ; System segment: MEM_READ | MEM_WRITE | MEM_HIDDEN = 1 | 2 | 8 = 13
    mov al, 13
    mov [vm_state_data + vm_state.memory_map + (SEG_SYSTEM_START >> 8)], al
    
    ; Hidden segment (for evasion): MEM_READ | MEM_WRITE | MEM_HIDDEN | MEM_ENCRYPTED | MEM_MALWARE = 1 | 2 | 8 | 16 | 32 = 59
    mov al, 59
    mov [vm_state_data + vm_state.memory_map + (SEG_HIDDEN_START >> 8)], al
    
    pop rbp
    ret

; Check memory access permissions
; Input: RDI = address, RSI = required permissions
; Output: RAX = 1 if allowed, 0 if denied
vm_check_memory_access:
    push rbp
    mov rbp, rsp
    
    ; Get segment index (fixed: read address from RDI per dispatcher
    ; calling convention, and compare against SIL, not the clobbered BL)
    mov rax, rdi
    shr rax, 8
    and rax, 0xFF
    
    ; Get memory protection flags for this segment
    lea rbx, [vm_state_data + vm_state.memory_map]
    mov cl, [rbx + rax]
    
    ; Check if required permissions are granted
    and cl, sil
    cmp cl, sil
    je .access_allowed
    
    xor rax, rax
    pop rbp
    ret
    
.access_allowed:
    mov rax, 1
    pop rbp
    ret

; ============================================================================
; Polymorphic Code Support
; ============================================================================

; Initialize polymorphic opcode mappings
vm_init_polymorphic_mappings:
    push rbp
    mov rbp, rsp
    
    ; For now, set up a simple mapping
    ; In a real implementation, this would be more complex
    
    ; Standard opcodes map to themselves initially
    mov rdi, opcode_mapping_table
    mov rcx, 256
    xor rax, rax
.init_loop:
    stosb
    inc al                              ; Identity mapping: opcode -> itself
    loop .init_loop
    
    pop rbp
    ret

; Shuffle opcode mappings for polymorphic behavior
vm_shuffle_opcodes:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx
    
    ; Simple Fisher-Yates shuffle of opcode mappings
    mov rcx, 256
    dec rcx
    
.shuffle_loop:
    ; Get random index
    call vm_get_random
    xor rdx, rdx
    div rcx
    mov rbx, rdx
    
    ; Swap opcodes at RCX and RBX
    lea rsi, [opcode_mapping_table]
    mov al, [rsi + rcx]
    mov ah, [rsi + rbx]
    mov [rsi + rbx], al
    mov [rsi + rcx], ah
    
    loop .shuffle_loop
    
    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret

; Get polymorphic opcode for standard opcode
; Input: AL = standard opcode
; Output: AL = polymorphic opcode
vm_get_polymorphic_opcode:
    push rbp
    mov rbp, rsp
    
    movzx rcx, al
    lea rax, [opcode_mapping_table]
    mov al, [rax + rcx]
    
    pop rbp
    ret

; ============================================================================
; Random Number Generation
; ============================================================================

; Seed random number generator
vm_seed_random:
    push rbp
    mov rbp, rsp
    
    ; Use timestamp and CPU features for seeding
    rdtsc
    xor rax, rdx
    mov [random_seed], rax
    
    pop rbp
    ret

; Generate pseudo-random number
; Input: None
; Output: RAX = random number
vm_get_random:
    push rbp
    mov rbp, rsp
    
    ; Simple LCG random number generator
    mov rax, [random_seed]
    imul rax, 1664525
    add rax, 1013904223
    mov [random_seed], rax
    
    pop rbp
    ret

; ============================================================================
; Utility Functions
; ============================================================================

; Check for software breakpoints in code segment
vm_check_software_breakpoints:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdi
    
    xor rax, rax
    mov rbx, vm_memory
    add rbx, SEG_CODE_START
    mov rcx, SEG_CODE_END - SEG_CODE_START
    
.check_loop:
    cmp byte [rbx], 0xCC  ; INT 3 instruction
    je .breakpoint_found
    inc rbx
    loop .check_loop
    
    pop rdi
    pop rcx
    pop rbx
    pop rbp
    ret
    
.breakpoint_found:
    mov rax, 1
    pop rdi
    pop rcx
    pop rbx
    pop rbp
    ret

; Encrypt sensitive memory regions
vm_encrypt_sensitive_memory:
    ; TODO: Implement memory encryption for evasion
    ret

; ============================================================================
; Data Section
; ============================================================================

section .data
    ; Opcode mapping table for polymorphic behavior
    opcode_mapping_table: times 256 db 0
    
    ; Random number generator seed
    random_seed: dq 0x123456789ABCDEF0

section .bss
    ; VM state backup for checkpointing
    vm_state_backup: resb vm_state_size

; Calculate VM state structure size
; This must be calculated after the vm_state structure is defined in config
; For now, use a fixed size of 512 bytes
%assign vm_state_size 512

section .data
MSG_EVASION_RAISED: db "[!] Analysis environment detected - evasion level raised to %d", 10, 0
section .text
