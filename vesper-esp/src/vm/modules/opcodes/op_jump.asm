; ============================================================================
; Virtual ESP Control Flow Module
; Jump, conditional jump and subroutine instructions for the Virtual ESP VM
; ============================================================================
;
; Jump targets are absolute 16-bit addresses into the 64KB virtual address
; space (the assembler resolves labels against the program origin). The
; dispatcher bounds- and permission-checks the PC on every fetch, so a wild
; target is caught there on the next instruction.
;
; CALL/RET use the VM stack managed by vm_memory.asm (0x8000-0x83FF, grows
; downward): CALL pushes the return address (PC after the operand), RET pops
; it. A RET with an empty VM stack pops 0 via the underflow path in
; vm_pop_stack and continues at address 0.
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

extern vm_push_stack
extern vm_pop_stack

; ============================================================================
; JMP - Unconditional Jump (0x16)
; Format: 0x16 [addr_low] [addr_high]
; ============================================================================
opcode_jmp:
    push rbp
    mov rbp, rsp

    ; Load 16-bit target address
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx rdx, word [rbx]

    ; Set PC to the target
    mov [vm_state_data + vm_state.pc], rdx

    pop rbp
    ret

; ============================================================================
; JZ - Jump if Zero Flag Set (0x17)
; Format: 0x17 [addr_low] [addr_high]
; ============================================================================
opcode_jz:
    push rbp
    mov rbp, rsp

    ; Load 16-bit target address (PC advances past the operand either way)
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx rdx, word [rbx]
    add qword [vm_state_data + vm_state.pc], 2

    ; Jump only when FLAG_ZERO is set
    test byte [vm_state_data + vm_state.flags], FLAG_ZERO
    jz .done
    mov [vm_state_data + vm_state.pc], rdx

.done:
    pop rbp
    ret

; ============================================================================
; JNZ - Jump if Zero Flag Clear (0x18)
; Format: 0x18 [addr_low] [addr_high]
; ============================================================================
opcode_jnz:
    push rbp
    mov rbp, rsp

    ; Load 16-bit target address (PC advances past the operand either way)
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx rdx, word [rbx]
    add qword [vm_state_data + vm_state.pc], 2

    ; Jump only when FLAG_ZERO is clear
    test byte [vm_state_data + vm_state.flags], FLAG_ZERO
    jnz .done
    mov [vm_state_data + vm_state.pc], rdx

.done:
    pop rbp
    ret

; ============================================================================
; CALL - Call Subroutine (0x19)
; Format: 0x19 [addr_low] [addr_high]
; Pushes the return address (PC after the operand) onto the VM stack.
; ============================================================================
opcode_call:
    push rbp
    mov rbp, rsp

    ; Load 16-bit target address; PC now points past the operand, which is
    ; exactly the return address RET should jump back to
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx edx, word [rbx]
    add qword [vm_state_data + vm_state.pc], 2

    ; Push the return address onto the VM stack (preserve the target across
    ; the call - the stack-overflow path can clobber RDX)
    push rdx
    mov rsi, [vm_state_data + vm_state.pc]
    call vm_push_stack
    pop rdx

    ; Jump to the subroutine
    mov [vm_state_data + vm_state.pc], rdx

    pop rbp
    ret

; ============================================================================
; RET - Return from Subroutine (0x1A)
; Format: 0x1A
; Pops the return address pushed by CALL into the PC.
; ============================================================================
opcode_ret:
    push rbp
    mov rbp, rsp

    call vm_pop_stack               ; RAX = return address (0 on underflow)
    mov [vm_state_data + vm_state.pc], rax

    pop rbp
    ret
