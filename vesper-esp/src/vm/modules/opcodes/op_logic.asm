; ============================================================================
; Virtual ESP Logic Operations Module
; Bitwise and shift instructions for the Virtual ESP VM
; ============================================================================
;
; Flag semantics for every handler in this module (op_logic_update_flags):
;   FLAG_ZERO     - set when the result is zero, cleared otherwise
;   FLAG_CARRY    - SHL/SHR: last bit shifted out; AND/OR/XOR/NOT: cleared
;   FLAG_OVERFLOW - always cleared (undefined for bitwise ops on this ISA)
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

; ============================================================================
; Shared flag update
; Input: RSI = result value, DL = carry bit (0 or 1)
; ============================================================================
op_logic_update_flags:
    shl dl, 1                       ; 0/1 -> FLAG_CARRY position (0x02)
    and byte [vm_state_data + vm_state.flags], ~(FLAG_ZERO | FLAG_CARRY | FLAG_OVERFLOW)
    or  byte [vm_state_data + vm_state.flags], dl
    test rsi, rsi
    jnz .done
    or  byte [vm_state_data + vm_state.flags], FLAG_ZERO
.done:
    ret

; ============================================================================
; AND Immediate with Register (0x0D)
; Format: 0x0D [register] [value]
; ============================================================================
opcode_and_imm:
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

    ; Load 8-bit immediate value
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx r8d, byte [rbx]
    inc qword [vm_state_data + vm_state.pc]

    ; AND with the current register value (AND clears host CF/OF)
    lea rax, [vm_state_data + vm_state.registers]
    mov rsi, [rax + rcx*8]
    and rsi, r8
    mov [rax + rcx*8], rsi

    setc dl                         ; always 0 after AND; keeps the tail uniform
    call op_logic_update_flags

.done:
    pop rbp
    ret

; ============================================================================
; AND Register with Register (0x0E)
; Format: 0x0E [source_reg] [dest_reg]   (dst &= src)
; ============================================================================
opcode_and_reg:
    push rbp
    mov rbp, rsp

    ; Load source register number
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx rcx, byte [rbx]
    inc qword [vm_state_data + vm_state.pc]

    ; Validate source register
    cmp cl, NUM_VREGS
    jge .done

    ; Load destination register number
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx r8d, byte [rbx]
    inc qword [vm_state_data + vm_state.pc]

    ; Validate destination register
    cmp r8b, NUM_VREGS
    jge .done

    ; dst &= src (AND clears host CF/OF)
    lea rax, [vm_state_data + vm_state.registers]
    mov rsi, [rax + r8*8]
    and rsi, [rax + rcx*8]
    mov [rax + r8*8], rsi

    setc dl
    call op_logic_update_flags

.done:
    pop rbp
    ret

; ============================================================================
; OR Immediate with Register (0x0F)
; Format: 0x0F [register] [value]
; ============================================================================
opcode_or_imm:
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

    ; Load 8-bit immediate value
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx r8d, byte [rbx]
    inc qword [vm_state_data + vm_state.pc]

    ; OR with the current register value (OR clears host CF/OF)
    lea rax, [vm_state_data + vm_state.registers]
    mov rsi, [rax + rcx*8]
    or  rsi, r8
    mov [rax + rcx*8], rsi

    setc dl
    call op_logic_update_flags

.done:
    pop rbp
    ret

; ============================================================================
; OR Register with Register (0x10)
; Format: 0x10 [source_reg] [dest_reg]   (dst |= src)
; ============================================================================
opcode_or_reg:
    push rbp
    mov rbp, rsp

    ; Load source register number
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx rcx, byte [rbx]
    inc qword [vm_state_data + vm_state.pc]

    ; Validate source register
    cmp cl, NUM_VREGS
    jge .done

    ; Load destination register number
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx r8d, byte [rbx]
    inc qword [vm_state_data + vm_state.pc]

    ; Validate destination register
    cmp r8b, NUM_VREGS
    jge .done

    ; dst |= src (OR clears host CF/OF)
    lea rax, [vm_state_data + vm_state.registers]
    mov rsi, [rax + r8*8]
    or  rsi, [rax + rcx*8]
    mov [rax + r8*8], rsi

    setc dl
    call op_logic_update_flags

.done:
    pop rbp
    ret

; ============================================================================
; XOR Immediate with Register (0x11)
; Format: 0x11 [register] [value]
; ============================================================================
opcode_xor_imm:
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

    ; Load 8-bit immediate value
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx r8d, byte [rbx]
    inc qword [vm_state_data + vm_state.pc]

    ; XOR with the current register value (XOR clears host CF/OF)
    lea rax, [vm_state_data + vm_state.registers]
    mov rsi, [rax + rcx*8]
    xor rsi, r8
    mov [rax + rcx*8], rsi

    setc dl
    call op_logic_update_flags

.done:
    pop rbp
    ret

; ============================================================================
; XOR Register with Register (0x12)
; Format: 0x12 [source_reg] [dest_reg]   (dst ^= src)
; ============================================================================
opcode_xor_reg:
    push rbp
    mov rbp, rsp

    ; Load source register number
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx rcx, byte [rbx]
    inc qword [vm_state_data + vm_state.pc]

    ; Validate source register
    cmp cl, NUM_VREGS
    jge .done

    ; Load destination register number
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx r8d, byte [rbx]
    inc qword [vm_state_data + vm_state.pc]

    ; Validate destination register
    cmp r8b, NUM_VREGS
    jge .done

    ; dst ^= src (XOR clears host CF/OF)
    lea rax, [vm_state_data + vm_state.registers]
    mov rsi, [rax + r8*8]
    xor rsi, [rax + rcx*8]
    mov [rax + r8*8], rsi

    setc dl
    call op_logic_update_flags

.done:
    pop rbp
    ret

; ============================================================================
; NOT Register (0x13)
; Format: 0x13 [register]
; ============================================================================
opcode_not:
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

    ; Invert all bits (NOT affects no host flags, so carry is cleared
    ; explicitly to match the other logic ops)
    lea rax, [vm_state_data + vm_state.registers]
    mov rsi, [rax + rcx*8]
    not rsi
    mov [rax + rcx*8], rsi

    xor edx, edx
    call op_logic_update_flags

.done:
    pop rbp
    ret

; ============================================================================
; SHL Register by Immediate (0x14)
; Format: 0x14 [register] [count]
; The hardware masks the count to 0-63; FLAG_CARRY gets the last bit out.
; ============================================================================
opcode_shl:
    push rbp
    mov rbp, rsp

    ; Load register number
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx r8d, byte [rbx]
    inc qword [vm_state_data + vm_state.pc]

    ; Validate register
    cmp r8b, NUM_VREGS
    jge .done

    ; Load 8-bit shift count
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx rcx, byte [rbx]
    inc qword [vm_state_data + vm_state.pc]

    ; Shift left (CF = last bit shifted out)
    lea rax, [vm_state_data + vm_state.registers]
    mov rsi, [rax + r8*8]
    shl rsi, cl
    mov [rax + r8*8], rsi           ; store before reading CF (MOV keeps flags)

    setc dl
    call op_logic_update_flags

.done:
    pop rbp
    ret

; ============================================================================
; SHR Register by Immediate (0x15)
; Format: 0x15 [register] [count]
; The hardware masks the count to 0-63; FLAG_CARRY gets the last bit out.
; ============================================================================
opcode_shr:
    push rbp
    mov rbp, rsp

    ; Load register number
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx r8d, byte [rbx]
    inc qword [vm_state_data + vm_state.pc]

    ; Validate register
    cmp r8b, NUM_VREGS
    jge .done

    ; Load 8-bit shift count
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx rcx, byte [rbx]
    inc qword [vm_state_data + vm_state.pc]

    ; Shift right (CF = last bit shifted out)
    lea rax, [vm_state_data + vm_state.registers]
    mov rsi, [rax + r8*8]
    shr rsi, cl
    mov [rax + r8*8], rsi           ; store before reading CF (MOV keeps flags)

    setc dl
    call op_logic_update_flags

.done:
    pop rbp
    ret

