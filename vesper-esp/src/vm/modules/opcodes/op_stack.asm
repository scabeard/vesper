; ============================================================================
; Virtual ESP Stack Operations Module
; VM stack instructions for the Virtual ESP VM
; ============================================================================
;
; All handlers delegate to the runtime stack helpers in vm_memory.asm
; (vm_push_stack / vm_pop_stack), which manage the stack region
; 0x8000-0x83FF growing downward and trigger the evasion path on
; overflow/underflow. PUSH_ALL saves V0-V7 in ascending order; POP_ALL
; restores them in reverse, so the pair is always balanced.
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
; PUSH - Push Register onto the VM Stack (0x1B)
; Format: 0x1B [register]
; ============================================================================
opcode_push:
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

    ; Push the register value (vm_push_stack takes the value in RSI and
    ; clobbers RAX/RBX/RCX - nothing is live afterwards)
    lea rax, [vm_state_data + vm_state.registers]
    mov rsi, [rax + rcx*8]
    call vm_push_stack

.done:
    pop rbp
    ret

; ============================================================================
; POP - Pop the VM Stack into a Register (0x1C)
; Format: 0x1C [register]
; Updates FLAG_ZERO from the popped value, like LOAD/MOV do.
; ============================================================================
opcode_pop:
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
    jge .done

    ; Pop the value (vm_pop_stack returns it in RAX and clobbers RBX/RCX/RSI,
    ; so preserve the register index on the host stack)
    push rcx
    call vm_pop_stack
    pop rcx

    ; Store into the register
    lea rbx, [vm_state_data + vm_state.registers]
    mov [rbx + rcx*8], rax

    ; Track the zero flag like LOAD/MOV do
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
; PUSH_ALL / POP_ALL helpers
; ============================================================================
%macro VM_PUSH_VREG 1
    mov rsi, [vm_state_data + vm_state.registers + (%1)*8]
    call vm_push_stack
%endmacro

%macro VM_POP_VREG 1
    call vm_pop_stack
    mov [vm_state_data + vm_state.registers + (%1)*8], rax
%endmacro

; ============================================================================
; PUSH_ALL - Push All General-Purpose Registers (0x1D)
; Format: 0x1D
; Pushes V0, V1, ..., V7 in ascending order.
; ============================================================================
opcode_push_all:
    push rbp
    mov rbp, rsp

    VM_PUSH_VREG 0
    VM_PUSH_VREG 1
    VM_PUSH_VREG 2
    VM_PUSH_VREG 3
    VM_PUSH_VREG 4
    VM_PUSH_VREG 5
    VM_PUSH_VREG 6
    VM_PUSH_VREG 7

    pop rbp
    ret

; ============================================================================
; POP_ALL - Pop All General-Purpose Registers (0x1E)
; Format: 0x1E
; Pops in reverse order (V7 first, V0 last) to mirror PUSH_ALL.
; ============================================================================
opcode_pop_all:
    push rbp
    mov rbp, rsp

    VM_POP_VREG 7
    VM_POP_VREG 6
    VM_POP_VREG 5
    VM_POP_VREG 4
    VM_POP_VREG 3
    VM_POP_VREG 2
    VM_POP_VREG 1
    VM_POP_VREG 0

    pop rbp
    ret
