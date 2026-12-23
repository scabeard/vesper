; ============================================================================
; Virtual ESP Arithmetic Operations Module
; Arithmetic instructions for the Virtual ESP VM
; Evasion-focused implementation with overflow detection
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
; ADD Immediate to Register (0x05)
; Format: 0x05 [register] [value]
; ============================================================================
opcode_add_imm:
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
    jge .invalid_register
    
    ; Load 8-bit immediate value
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx rdx, byte [rbx]
    inc qword [vm_state_data + vm_state.pc]
    
    ; Load current register value
    lea rax, [vm_state_data + vm_state.registers]
    mov rsi, [rax + rcx*8]
    
    ; Perform addition with overflow detection
    add rsi, rdx
    
    ; Check for overflow
    jo .overflow_detected
    
    ; Check for carry
    jc .carry_detected
    
    ; Store result
    mov [rax + rcx*8], rsi
    
    ; Update flags
    test rsi, rsi
    jz .set_zero_flag
    and byte [vm_state_data + vm_state.flags], ~(FLAG_ZERO | FLAG_CARRY | FLAG_OVERFLOW)
    jmp .done
    
.set_zero_flag:
    or byte [vm_state_data + vm_state.flags], FLAG_ZERO
    and byte [vm_state_data + vm_state.flags], ~(FLAG_CARRY | FLAG_OVERFLOW)
    jmp .done
    
.carry_detected:
    or byte [vm_state_data + vm_state.flags], FLAG_CARRY
    and byte [vm_state_data + vm_state.flags], ~(FLAG_ZERO | FLAG_OVERFLOW)
    jmp .done
    
.overflow_detected:
    or byte [vm_state_data + vm_state.flags], FLAG_OVERFLOW
    and byte [vm_state_data + vm_state.flags], ~(FLAG_ZERO | FLAG_CARRY)
    call vm_activate_evasion_if_suspicious
    
.invalid_register:
    ; Invalid register - could be anti-analysis
    call vm_activate_evasion_if_suspicious
    
.done:
    pop rbp
    ret

; ============================================================================
; ADD Register to Register (0x06)
; Format: 0x06 [source_reg] [dest_reg]
; ============================================================================
opcode_add_reg:
    push rbp
    mov rbp, rsp
    
    ; Load source register number
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx rcx, byte [rbx]   ; zero-extend: stale upper bits would corrupt the index
    inc qword [vm_state_data + vm_state.pc]
    
    ; Validate source register
    cmp cl, NUM_VREGS
    jge .invalid_register
    
    ; Load destination register number
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx r8d, byte [rbx]  ; zero-extend: stale upper bits would corrupt the index
    inc qword [vm_state_data + vm_state.pc]
    
    ; Validate destination register
    cmp r8b, NUM_VREGS
    jge .invalid_register
    
    ; Load source register value
    lea rax, [vm_state_data + vm_state.registers]
    mov rsi, [rax + rcx*8]
    
    ; Load destination register value
    mov rdi, [rax + r8*8]
    
    ; Perform addition with overflow detection
    add rdi, rsi
    
    ; Check for overflow
    jo .overflow_detected
    
    ; Check for carry
    jc .carry_detected
    
    ; Store result in destination register
    mov [rax + r8*8], rdi
    
    ; Update flags
    test rdi, rdi
    jz .set_zero_flag
    and byte [vm_state_data + vm_state.flags], ~(FLAG_ZERO | FLAG_CARRY | FLAG_OVERFLOW)
    jmp .done
    
.set_zero_flag:
    or byte [vm_state_data + vm_state.flags], FLAG_ZERO
    and byte [vm_state_data + vm_state.flags], ~(FLAG_CARRY | FLAG_OVERFLOW)
    jmp .done
    
.carry_detected:
    or byte [vm_state_data + vm_state.flags], FLAG_CARRY
    and byte [vm_state_data + vm_state.flags], ~(FLAG_ZERO | FLAG_OVERFLOW)
    jmp .done
    
.overflow_detected:
    or byte [vm_state_data + vm_state.flags], FLAG_OVERFLOW
    and byte [vm_state_data + vm_state.flags], ~(FLAG_ZERO | FLAG_CARRY)
    call vm_activate_evasion_if_suspicious
    
.invalid_register:
    ; Invalid register - could be anti-analysis
    call vm_activate_evasion_if_suspicious
    
.done:
    pop rbp
    ret

; ============================================================================
; SUB Immediate from Register (0x07)
; Format: 0x07 [register] [value]
; ============================================================================
opcode_sub_imm:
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
    jge .invalid_register
    
    ; Load 8-bit immediate value
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx rdx, byte [rbx]
    inc qword [vm_state_data + vm_state.pc]
    
    ; Load current register value
    lea rax, [vm_state_data + vm_state.registers]
    mov rsi, [rax + rcx*8]
    
    ; Perform subtraction with overflow detection
    sub rsi, rdx
    
    ; Check for overflow
    jo .overflow_detected
    
    ; Check for borrow (carry flag set when borrow occurs)
    jc .borrow_detected
    
    ; Store result
    mov [rax + rcx*8], rsi
    
    ; Update flags
    test rsi, rsi
    jz .set_zero_flag
    and byte [vm_state_data + vm_state.flags], ~(FLAG_ZERO | FLAG_CARRY | FLAG_OVERFLOW)
    jmp .done
    
.set_zero_flag:
    or byte [vm_state_data + vm_state.flags], FLAG_ZERO
    and byte [vm_state_data + vm_state.flags], ~(FLAG_CARRY | FLAG_OVERFLOW)
    jmp .done
    
.borrow_detected:
    or byte [vm_state_data + vm_state.flags], FLAG_CARRY
    and byte [vm_state_data + vm_state.flags], ~(FLAG_ZERO | FLAG_OVERFLOW)
    jmp .done
    
.overflow_detected:
    or byte [vm_state_data + vm_state.flags], FLAG_OVERFLOW
    and byte [vm_state_data + vm_state.flags], ~(FLAG_ZERO | FLAG_CARRY)
    call vm_activate_evasion_if_suspicious
    
.invalid_register:
    ; Invalid register - could be anti-analysis
    call vm_activate_evasion_if_suspicious
    
.done:
    pop rbp
    ret

; ============================================================================
; SUB Register from Register (0x08)
; Format: 0x08 [source_reg] [dest_reg]
; ============================================================================
opcode_sub_reg:
    push rbp
    mov rbp, rsp
    
    ; Load source register number
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx rcx, byte [rbx]   ; zero-extend: stale upper bits would corrupt the index
    inc qword [vm_state_data + vm_state.pc]
    
    ; Validate source register
    cmp cl, NUM_VREGS
    jge .invalid_register
    
    ; Load destination register number
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx r8d, byte [rbx]  ; zero-extend: stale upper bits would corrupt the index
    inc qword [vm_state_data + vm_state.pc]
    
    ; Validate destination register
    cmp r8b, NUM_VREGS
    jge .invalid_register
    
    ; Load source register value
    lea rax, [vm_state_data + vm_state.registers]
    mov rsi, [rax + rcx*8]
    
    ; Load destination register value
    mov rdi, [rax + r8*8]
    
    ; Perform subtraction with overflow detection
    sub rdi, rsi
    
    ; Check for overflow
    jo .overflow_detected
    
    ; Check for borrow (carry flag set when borrow occurs)
    jc .borrow_detected
    
    ; Store result in destination register
    mov [rax + r8*8], rdi
    
    ; Update flags
    test rdi, rdi
    jz .set_zero_flag
    and byte [vm_state_data + vm_state.flags], ~(FLAG_ZERO | FLAG_CARRY | FLAG_OVERFLOW)
    jmp .done
    
.set_zero_flag:
    or byte [vm_state_data + vm_state.flags], FLAG_ZERO
    and byte [vm_state_data + vm_state.flags], ~(FLAG_CARRY | FLAG_OVERFLOW)
    jmp .done
    
.borrow_detected:
    or byte [vm_state_data + vm_state.flags], FLAG_CARRY
    and byte [vm_state_data + vm_state.flags], ~(FLAG_ZERO | FLAG_OVERFLOW)
    jmp .done
    
.overflow_detected:
    or byte [vm_state_data + vm_state.flags], FLAG_OVERFLOW
    and byte [vm_state_data + vm_state.flags], ~(FLAG_ZERO | FLAG_CARRY)
    call vm_activate_evasion_if_suspicious
    
.invalid_register:
    ; Invalid register - could be anti-analysis
    call vm_activate_evasion_if_suspicious
    
.done:
    pop rbp
    ret

; ============================================================================
; MUL Immediate with Register (0x09)
; Format: 0x09 [register] [value]
; ============================================================================
opcode_mul_imm:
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
    jge .invalid_register
    
    ; Load 8-bit immediate value
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx rsi, byte [rbx]        ; Use RSI for immediate value
    inc qword [vm_state_data + vm_state.pc]
    
    ; Check for multiplication by zero
    test rsi, rsi
    jz .multiply_by_zero
    
    ; Load current register value
    lea rax, [vm_state_data + vm_state.registers]
    mov rdi, [rax + rcx*8]
    
    ; Check for multiplication by one (identity)
    cmp rsi, 1
    je .multiply_by_one
    
    ; Perform multiplication
    mov rax, rdi
    mul rsi                      ; RAX = RAX * RSI, RDX:RAX = 128-bit result

    ; Check for overflow (result too large for 64-bit)
    jo .overflow_detected
    test rdx, rdx                ; Check if high 64 bits are non-zero
    jnz .overflow_detected

    ; Store result - RAX holds the product, so reload the register-file
    ; base before indexing (previously the product was used as the base)
    mov rdi, rax                 ; save product
    lea rax, [vm_state_data + vm_state.registers]
    mov [rax + rcx*8], rdi

    ; Update flags
    test rdi, rdi
    jz .set_zero_flag
    and byte [vm_state_data + vm_state.flags], ~(FLAG_ZERO | FLAG_CARRY | FLAG_OVERFLOW)
    jmp .done

.multiply_by_zero:
    ; Multiplication by zero - set register to zero
    lea rax, [vm_state_data + vm_state.registers]
    mov qword [rax + rcx*8], 0
    or byte [vm_state_data + vm_state.flags], FLAG_ZERO
    and byte [vm_state_data + vm_state.flags], ~(FLAG_CARRY | FLAG_OVERFLOW)
    jmp .done
    
.multiply_by_one:
    ; Multiplication by one - no change needed
    and byte [vm_state_data + vm_state.flags], ~(FLAG_ZERO | FLAG_CARRY | FLAG_OVERFLOW)
    jmp .done
    
.set_zero_flag:
    or byte [vm_state_data + vm_state.flags], FLAG_ZERO
    and byte [vm_state_data + vm_state.flags], ~(FLAG_CARRY | FLAG_OVERFLOW)
    jmp .done
    
.overflow_detected:
    or byte [vm_state_data + vm_state.flags], FLAG_OVERFLOW
    and byte [vm_state_data + vm_state.flags], ~(FLAG_ZERO | FLAG_CARRY)
    call vm_activate_evasion_if_suspicious
    
.invalid_register:
    ; Invalid register - could be anti-analysis
    call vm_activate_evasion_if_suspicious
    
.done:
    pop rbp
    ret

; ============================================================================
; DIV Immediate from Register (0x0B)
; Format: 0x0B [register] [value]
; ============================================================================
opcode_div_imm:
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
    jge .invalid_register
    
    ; Load 8-bit immediate value (divisor)
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx rsi, byte [rbx]  ; Use RSI for divisor to avoid conflict
    inc qword [vm_state_data + vm_state.pc]
    
    ; Check for division by zero
    test rsi, rsi
    jz .division_by_zero
    
    ; Load current register value (dividend)
    lea rax, [vm_state_data + vm_state.registers]
    mov rdi, [rax + rcx*8]
    
    ; Perform division
    mov rax, rdi              ; Move dividend to RAX
    xor rdx, rdx              ; Clear high part of dividend
    div rsi                   ; RDX:RAX / RSI, quotient in RAX, remainder in RDX

    ; Save results before RAX/RDX are touched again (the old code indexed
    ; with the quotient as base and clobbered the remainder via MUL)
    mov rdi, rax              ; save quotient
    mov r9, rdx               ; save remainder

    ; Store quotient
    lea rax, [vm_state_data + vm_state.registers]
    mov [rax + rcx*8], rdi

    ; Store remainder in next register (if available)
    cmp cl, NUM_VREGS - 1
    jge .no_remainder_store
    mov [rax + rcx*8 + 8], r9

.no_remainder_store:
    ; Update flags (based on the quotient)
    test rdi, rdi
    jz .set_zero_flag
    and byte [vm_state_data + vm_state.flags], ~(FLAG_ZERO | FLAG_CARRY | FLAG_OVERFLOW)
    jmp .done
    
.set_zero_flag:
    or byte [vm_state_data + vm_state.flags], FLAG_ZERO
    and byte [vm_state_data + vm_state.flags], ~(FLAG_CARRY | FLAG_OVERFLOW)
    jmp .done
    
.division_by_zero:
    ; Division by zero - activate evasion
    or byte [vm_state_data + vm_state.flags], FLAG_OVERFLOW
    and byte [vm_state_data + vm_state.flags], ~(FLAG_ZERO | FLAG_CARRY)
    call vm_activate_evasion
    
.invalid_register:
    ; Invalid register - could be anti-analysis
    call vm_activate_evasion_if_suspicious
    
.done:
    pop rbp
    ret

; ============================================================================
; Utility Functions
; ============================================================================

; Activate evasion if suspicious activity is detected
vm_activate_evasion_if_suspicious:
    push rbp
    mov rbp, rsp
    
    ; Check if we're in high evasion mode already
    mov al, [vm_state_data + vm_state.evasion_level]
    cmp al, EVASION_HIGH
    jge .already_evasive
    
    ; Increment suspicion counter
    inc qword [vm_state_data + vm_state.steps]
    
    ; Check if we should activate evasion
    mov rax, [vm_state_data + vm_state.steps]
    and rax, 0x0F  ; Check every 16th suspicious event
    jnz .no_evasion
    
    call vm_activate_evasion
    
.already_evasive:
.no_evasion:
    pop rbp
    ret

; ============================================================================
; MUL Register with Register (0x0A)
; Format: 0x0A [source_reg] [dest_reg]
; ============================================================================
opcode_mul_reg:
    push rbp
    mov rbp, rsp
    
    ; Load source register number
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx rcx, byte [rbx]   ; zero-extend: stale upper bits would corrupt the index
    inc qword [vm_state_data + vm_state.pc]
    
    ; Validate source register
    cmp cl, NUM_VREGS
    jge .invalid_register
    
    ; Load destination register number
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx r8d, byte [rbx]  ; zero-extend: stale upper bits would corrupt the index
    inc qword [vm_state_data + vm_state.pc]
    
    ; Validate destination register
    cmp r8b, NUM_VREGS
    jge .invalid_register
    
    ; Load source register value
    lea rax, [vm_state_data + vm_state.registers]
    mov rsi, [rax + rcx*8]
    
    ; Load destination register value
    mov rdi, [rax + r8*8]
    
    ; Check for multiplication by zero
    test rsi, rsi
    jz .multiply_by_zero
    
    ; Check for multiplication by one (identity)
    cmp rsi, 1
    je .multiply_by_one
    
    ; Perform multiplication
    mov rax, rdi
    mul rsi                      ; RAX = RAX * RSI, RDX:RAX = 128-bit result

    ; Check for overflow (result too large for 64-bit)
    jo .overflow_detected
    test rdx, rdx                ; Check if high 64 bits are non-zero
    jnz .overflow_detected

    ; Store result in destination register - reload the register-file
    ; base first (RAX currently holds the product)
    mov rdi, rax                 ; save product
    lea rax, [vm_state_data + vm_state.registers]
    mov [rax + r8*8], rdi

    ; Update flags
    test rdi, rdi
    jz .set_zero_flag
    and byte [vm_state_data + vm_state.flags], ~(FLAG_ZERO | FLAG_CARRY | FLAG_OVERFLOW)
    jmp .done

.multiply_by_zero:
    ; Multiplication by zero - set destination register to zero
    ; (RAX still holds the register-file base from the operand loads)
    mov qword [rax + r8*8], 0
    or byte [vm_state_data + vm_state.flags], FLAG_ZERO
    and byte [vm_state_data + vm_state.flags], ~(FLAG_CARRY | FLAG_OVERFLOW)
    jmp .done
    
.multiply_by_one:
    ; Multiplication by one - no change needed to destination
    and byte [vm_state_data + vm_state.flags], ~(FLAG_ZERO | FLAG_CARRY | FLAG_OVERFLOW)
    jmp .done
    
.set_zero_flag:
    or byte [vm_state_data + vm_state.flags], FLAG_ZERO
    and byte [vm_state_data + vm_state.flags], ~(FLAG_CARRY | FLAG_OVERFLOW)
    jmp .done
    
.overflow_detected:
    or byte [vm_state_data + vm_state.flags], FLAG_OVERFLOW
    and byte [vm_state_data + vm_state.flags], ~(FLAG_ZERO | FLAG_CARRY)
    call vm_activate_evasion_if_suspicious
    
.invalid_register:
    ; Invalid register - could be anti-analysis
    call vm_activate_evasion_if_suspicious
    
.done:
    pop rbp
    ret

; ============================================================================
; DIV Register from Register (0x0C)
; Format: 0x0C [source_reg] [dest_reg]
; ============================================================================
opcode_div_reg:
    push rbp
    mov rbp, rsp
    
    ; Load source register number (divisor)
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx rcx, byte [rbx]   ; zero-extend: stale upper bits would corrupt the index
    inc qword [vm_state_data + vm_state.pc]
    
    ; Validate source register
    cmp cl, NUM_VREGS
    jge .invalid_register
    
    ; Load destination register number (dividend)
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx r8d, byte [rbx]  ; zero-extend: stale upper bits would corrupt the index
    inc qword [vm_state_data + vm_state.pc]
    
    ; Validate destination register
    cmp r8b, NUM_VREGS
    jge .invalid_register
    
    ; Load source register value (divisor)
    lea rax, [vm_state_data + vm_state.registers]
    mov rsi, [rax + rcx*8]
    
    ; Load destination register value (dividend)
    mov rdi, [rax + r8*8]
    
    ; Check for division by zero
    test rsi, rsi
    jz .division_by_zero
    
    ; Perform division
    mov rax, rdi              ; Move dividend to RAX
    xor rdx, rdx              ; Clear high part of dividend
    div rsi                   ; RDX:RAX / RSI, quotient in RAX, remainder in RDX

    ; Save results before RAX/RDX are touched again
    mov rdi, rax              ; save quotient
    mov r9, rdx               ; save remainder

    ; Store quotient in destination register
    lea rax, [vm_state_data + vm_state.registers]
    mov [rax + r8*8], rdi

    ; Store remainder in the register after the source (if available)
    cmp cl, NUM_VREGS - 1
    jge .no_remainder_store
    mov [rax + rcx*8 + 8], r9

.no_remainder_store:
    ; Update flags (based on the quotient)
    test rdi, rdi
    jz .set_zero_flag
    and byte [vm_state_data + vm_state.flags], ~(FLAG_ZERO | FLAG_CARRY | FLAG_OVERFLOW)
    jmp .done
    
.set_zero_flag:
    or byte [vm_state_data + vm_state.flags], FLAG_ZERO
    and byte [vm_state_data + vm_state.flags], ~(FLAG_CARRY | FLAG_OVERFLOW)
    jmp .done
    
.division_by_zero:
    ; Division by zero - activate evasion
    or byte [vm_state_data + vm_state.flags], FLAG_OVERFLOW
    and byte [vm_state_data + vm_state.flags], ~(FLAG_ZERO | FLAG_CARRY)
    call vm_activate_evasion
    
.invalid_register:
    ; Invalid register - could be anti-analysis
    call vm_activate_evasion_if_suspicious
    
.done:
    pop rbp
    ret

; ============================================================================
; External function references (from dispatcher)
; ============================================================================
extern vm_activate_evasion
