; ============================================================================
; Virtual ESP System Operations Module
; System call, timestamp and random number instructions for the Virtual ESP VM
; ============================================================================
;
; SYSCALL ABI (V0 = call number, arguments in V1/V2, result in V0):
;   1  VM_SYS_PRINT_CHAR    V1 = character (low byte)   -> V0 = bytes written
;   2  VM_SYS_PRINT_STRING  V1 = addr16, V2 = length    -> V0 = bytes written
;                           (clamped to the end of the 64KB address space;
;                            V1 out of range -> V0 = -1)
;   3  VM_SYS_GET_TIME      -> V0 = 64-bit CPU timestamp (rdtsc)
;   4  VM_SYS_GET_RANDOM    -> V0 = next PRNG value
;   any other number        -> V0 = -1
; FLAG_ZERO tracks the V0 result.
;
; ============================================================================

bits 64
section .text

; ============================================================================
; Include configuration
; ============================================================================
%include "config/isa_config.asm"
%include "config/vm_config.asm"
%include "data/externs.asm"

extern vm_get_random

; VM syscall numbers
%define VM_SYS_PRINT_CHAR   1
%define VM_SYS_PRINT_STRING 2
%define VM_SYS_GET_TIME     3
%define VM_SYS_GET_RANDOM   4

; Host (Linux) syscall numbers
%define SYS_WRITE           1
%define STDOUT              1

; ============================================================================
; SYSCALL - VM System Call (0x23)
; Format: 0x23   (number in V0, see the ABI table in the header)
; ============================================================================
opcode_syscall:
    push rbp
    mov rbp, rsp

    lea rax, [vm_state_data + vm_state.registers]
    mov rcx, [rax]                  ; V0 = call number

    cmp rcx, VM_SYS_PRINT_CHAR
    je .print_char
    cmp rcx, VM_SYS_PRINT_STRING
    je .print_string
    cmp rcx, VM_SYS_GET_TIME
    je .get_time
    cmp rcx, VM_SYS_GET_RANDOM
    je .get_random

    ; Unknown call number
    mov r8, -1
    jmp .store_result

.print_char:
    ; Write the low byte of V1 to host stdout
    mov rax, [rax + 8]              ; V1
    mov [vm_sys_char_buf], al
    mov rax, SYS_WRITE
    mov rdi, STDOUT
    lea rsi, [vm_sys_char_buf]
    mov rdx, 1
    syscall
    mov r8, rax                     ; bytes written
    jmp .store_result

.print_string:
    ; Write V2 bytes from vm_memory[V1] to host stdout
    mov rsi, [rax + 8]              ; V1 = virtual address
    mov rdx, [rax + 16]             ; V2 = length
    cmp rsi, VM_MEMORY_SIZE
    jae .bad_address
    ; Clamp the length to the end of the address space
    mov rcx, VM_MEMORY_SIZE
    sub rcx, rsi
    cmp rdx, rcx
    cmova rdx, rcx
    ; write(STDOUT, vm_memory + addr, length)
    mov rbx, vm_memory
    add rbx, rsi
    mov rsi, rbx
    mov rax, SYS_WRITE
    mov rdi, STDOUT
    syscall
    mov r8, rax                     ; bytes written
    jmp .store_result

.bad_address:
    mov r8, -1
    jmp .store_result

.get_time:
    rdtsc                           ; EDX:EAX = 64-bit timestamp counter
    shl rdx, 32
    or  rax, rdx
    mov r8, rax
    jmp .store_result

.get_random:
    call vm_get_random
    mov r8, rax

.store_result:
    lea rax, [vm_state_data + vm_state.registers]
    mov [rax], r8                   ; result -> V0

    ; Zero flag from the result
    test r8, r8
    jz .set_zero_flag
    and byte [vm_state_data + vm_state.flags], ~FLAG_ZERO
    jmp .done

.set_zero_flag:
    or byte [vm_state_data + vm_state.flags], FLAG_ZERO

.done:
    pop rbp
    ret

; ============================================================================
; GET_TIME - Read CPU Timestamp Counter (0x24)
; Format: 0x24 [register]
; ============================================================================
opcode_get_time:
    push rbp
    mov rbp, rsp

    ; Load register number
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx rcx, byte [rbx]   ; zero-extend: stale upper bits would corrupt the index
    inc qword [vm_state_data + vm_state.pc]

    ; Validate register
    cmp cl, NUM_VREGS
    jge .done               ; invalid register: ignore (defensive; the
                            ; assembler can only emit V0-V7)

    rdtsc                           ; EDX:EAX = 64-bit timestamp counter
    shl rdx, 32
    or  rax, rdx

    lea rbx, [vm_state_data + vm_state.registers]
    mov [rbx + rcx*8], rax

    ; Track the zero flag like LOAD does (a TSC of 0 is theoretical only)
    test rax, rax
    jz .set_zero_flag
    and byte [vm_state_data + vm_state.flags], ~FLAG_ZERO
    jmp .done

.set_zero_flag:
    or byte [vm_state_data + vm_state.flags], FLAG_ZERO

.done:
    pop rbp
    ret

; ============================================================================
; GET_RANDOM - Read PRNG Value (0x25)
; Format: 0x25 [register]
; ============================================================================
opcode_get_random:
    push rbp
    mov rbp, rsp

    ; Load register number
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx rcx, byte [rbx]
    inc qword [vm_state_data + vm_state.pc]

    ; Validate register
    cmp cl, NUM_VREGS
    jge .done

    ; Preserve the register index, then draw from the VM PRNG
    push rcx
    call vm_get_random
    pop rcx

    lea rbx, [vm_state_data + vm_state.registers]
    mov [rbx + rcx*8], rax

    ; Track the zero flag like LOAD does
    test rax, rax
    jz .set_zero_flag
    and byte [vm_state_data + vm_state.flags], ~FLAG_ZERO
    jmp .done

.set_zero_flag:
    or byte [vm_state_data + vm_state.flags], FLAG_ZERO

.done:
    pop rbp
    ret

; ============================================================================
; Data Section
; ============================================================================

section .bss
    vm_sys_char_buf: resb 1         ; scratch for VM_SYS_PRINT_CHAR

