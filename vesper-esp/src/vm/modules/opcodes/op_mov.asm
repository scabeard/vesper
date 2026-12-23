; ============================================================================
; Virtual ESP MOV Operations Module
; Data movement instructions for the Virtual ESP VM
; Evasion-focused implementation for malware applications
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
; MOV Immediate to Register (0x01)
; Format: 0x01 [register] [value_low] [value_high]
; ============================================================================
opcode_mov_imm:
    push rbp
    mov rbp, rsp
    
    ; Load register number from next byte
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx rcx, byte [rbx]   ; zero-extend: stale upper bits would corrupt the index
    inc qword [vm_state_data + vm_state.pc]
    
    ; Validate register number (0-15)
    cmp cl, NUM_VREGS
    jge .invalid_register
    
    ; Load 16-bit immediate value
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx rdx, word [rbx]
    add qword [vm_state_data + vm_state.pc], 2
    
    ; Store in register (use LEA for safe addressing)
    lea rax, [vm_state_data + vm_state.registers]
    mov [rax + rcx*8], rdx
    
    ; Set zero flag if value is zero
    test rdx, rdx
    jz .set_zero_flag
    and byte [vm_state_data + vm_state.flags], ~FLAG_ZERO
    jmp .done
    
.set_zero_flag:
    or byte [vm_state_data + vm_state.flags], FLAG_ZERO
    
.invalid_register:
    ; Invalid register - could be anti-analysis
    call vm_activate_evasion_if_suspicious
    
.done:
    pop rbp
    ret

; ============================================================================
; MOV Register to Register (0x02)
; Format: 0x02 [source_reg] [dest_reg]
; ============================================================================
opcode_mov_reg:
    push rbp
    mov rbp, rsp
    
    ; Load source register number
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx rcx, byte [rbx]   ; zero-extend: stale upper bits would corrupt the index
    inc qword [vm_state_data + vm_state.pc]
    
    ; Validate source register (0-15)
    cmp cl, NUM_VREGS
    jge .invalid_register
    
    ; Load destination register number
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx r8d, byte [rbx]  ; zero-extend: stale upper bits would corrupt the index
    inc qword [vm_state_data + vm_state.pc]
    
    ; Validate destination register (0-15)
    cmp r8b, NUM_VREGS
    jge .invalid_register
    
    ; Move value from source to destination
    lea rax, [vm_state_data + vm_state.registers]
    mov rdx, [rax + rcx*8]
    mov [rax + r8*8], rdx
    
    ; Set zero flag if value is zero
    test rdx, rdx
    jz .set_zero_flag
    and byte [vm_state_data + vm_state.flags], ~FLAG_ZERO
    jmp .done
    
.set_zero_flag:
    or byte [vm_state_data + vm_state.flags], FLAG_ZERO
    
.invalid_register:
    ; Invalid register - could be anti-analysis
    call vm_activate_evasion_if_suspicious
    
.done:
    pop rbp
    ret

; ============================================================================
; LOAD from Memory to Register (0x03)
; Format: 0x03 [register] [address_low] [address_high]
; ============================================================================
opcode_load:
    push rbp
    mov rbp, rsp
    
    ; Load register number
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx rcx, byte [rbx]   ; zero-extend: stale upper bits would corrupt the index
    inc qword [vm_state_data + vm_state.pc]
    
    ; Validate register (0-15)
    cmp cl, NUM_VREGS
    jge .invalid_register
    
    ; Load 16-bit memory address
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx rdx, word [rbx]
    add qword [vm_state_data + vm_state.pc], 2
    
    ; Check memory access permissions
    ; vm_check_memory_access takes RDI=address, RSI=permissions and
    ; clobbers RCX and RDX - preserve the register index and address first
    mov r9, rcx              ; preserve register index
    mov r8, rdx              ; preserve target address
    mov rdi, rdx
    mov rsi, MEM_READ
    call vm_check_memory_access
    test rax, rax
    jz .access_violation

    ; Load 64-bit value from memory
    mov rbx, vm_memory
    add rbx, r8
    mov rdx, [rbx]

    ; Store in register (use LEA for safe addressing)
    lea rax, [vm_state_data + vm_state.registers]
    mov [rax + r9*8], rdx
    
    ; Set zero flag if value is zero
    test rdx, rdx
    jz .set_zero_flag
    and byte [vm_state_data + vm_state.flags], ~FLAG_ZERO
    jmp .done
    
.set_zero_flag:
    or byte [vm_state_data + vm_state.flags], FLAG_ZERO
    
.access_violation:
    ; Memory access violation - activate evasion
    call vm_activate_evasion
    
.invalid_register:
    ; Invalid register - could be anti-analysis
    call vm_activate_evasion_if_suspicious
    
.done:
    pop rbp
    ret

; ============================================================================
; STORE from Register to Memory (0x04)
; Format: 0x04 [register] [address_low] [address_high]
; ============================================================================
opcode_store:
    push rbp
    mov rbp, rsp
    
    ; Load register number
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx rcx, byte [rbx]   ; zero-extend: stale upper bits would corrupt the index
    inc qword [vm_state_data + vm_state.pc]
    
    ; Validate register (0-15)
    cmp cl, NUM_VREGS
    jge .invalid_register
    
    ; Load 16-bit memory address
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx rdx, word [rbx]
    add qword [vm_state_data + vm_state.pc], 2
    
    ; Check memory access permissions
    ; vm_check_memory_access takes RDI=address, RSI=permissions and
    ; clobbers RCX and RDX - preserve the register index and address first
    mov r9, rcx              ; preserve register index
    mov r8, rdx              ; preserve target address
    mov rdi, rdx
    mov rsi, MEM_WRITE
    call vm_check_memory_access
    test rax, rax
    jz .access_violation

    ; Load value from register (use LEA for safe addressing)
    lea rax, [vm_state_data + vm_state.registers]
    mov rdx, [rax + r9*8]

    ; Store 64-bit value to memory
    mov rbx, vm_memory
    add rbx, r8
    mov [rbx], rdx
    
    ; Set zero flag if value is zero
    test rdx, rdx
    jz .set_zero_flag
    and byte [vm_state_data + vm_state.flags], ~FLAG_ZERO
    jmp .done
    
.set_zero_flag:
    or byte [vm_state_data + vm_state.flags], FLAG_ZERO
    
.access_violation:
    ; Memory access violation - activate evasion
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
    and rax, 0x07  ; Check every 8th suspicious event
    jnz .no_evasion
    
    call vm_activate_evasion
    
.already_evasive:
.no_evasion:
    pop rbp
    ret

; ============================================================================
; NOP Operation (0x00)
; Format: 0x00
; Does nothing, used for padding and evasion
; ============================================================================
opcode_nop:
    push rbp
    mov rbp, rsp
    
    ; Increment execution counters
    inc qword [vm_state_data + vm_state.cycles]
    inc qword [vm_state_data + vm_state.steps]
    
    ; Occasionally transform NOP into polymorphic instruction
    call vm_get_random
    and rax, 0xFF
    cmp al, 128  ; 50% chance
    jl .done
    
    ; Transform into a different harmless instruction
    call vm_transform_instruction
    
.done:
    pop rbp
    ret

; ============================================================================
; HALT Operation (0xFF)
; Format: 0xFF
; Stops VM execution
; ============================================================================
opcode_halt:
    push rbp
    mov rbp, rsp

    ; Snapshot final state for the dispatcher shutdown report
    ; (trace erasure below wipes the live registers)
    lea rsi, [vm_state_data + vm_state.registers]
    lea rdi, [vm_final_registers]
    mov rcx, 16
    rep movsq
    mov rax, [vm_state_data + vm_state.cycles]
    mov [vm_final_cycles], rax

    ; Perform cleanup if needed
    call vm_erase_execution_traces
    
    ; Halt execution - clear the running flag so the dispatcher main
    ; loop exits cleanly (hlt is privileged and would crash a userland VM)
    mov byte [vm_state_data + vm_state.running], 0
    
    pop rbp
    ret

; ============================================================================
; External function references (from dispatcher)
; ============================================================================
extern vm_activate_evasion
extern vm_final_registers
extern vm_final_cycles
extern vm_check_memory_access
extern vm_get_random
extern vm_transform_instruction
extern vm_erase_execution_traces
