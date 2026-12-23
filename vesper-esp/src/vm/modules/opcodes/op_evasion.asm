; ============================================================================
; Virtual ESP Evasion Operations Module
; Obfuscation instructions for the Virtual ESP VM (0x83-0x86)
; ============================================================================
;
; These opcodes are dispatched through the evasion path, NOT the jump table:
; the dispatcher's unknown-opcode branch routes 0x80+ to
; vm_handle_evasion_opcode (evasion.asm), which calls the handlers below.
; Keeping them off the table is deliberate - the evasion range is meant to
; be reached by a separate, less obvious code path.
;
; ENCODE / DECODE (R_ADDR16):  encode Vx, [addr16]
;   In-place rotating-XOR of a memory region - the same algorithm family as
;   vm_gsocket_encrypt_data and the Crypter tab's "Rotating XOR":
;       byte[i] ^= key32 low byte;  key32 = ROR(key32, 1)
;   Vx holds the region length; the 32-bit key is taken from the low half of
;   V(x+1) (the next-register convention, like WRITE_PORT/DIV). The length is
;   clamped to the end of the 64KB address space and the actual byte count is
;   written back to Vx; FLAG_ZERO tracks the count.
;   DECODE is the identical transform: the key schedule restarts from the
;   same initial key, so applying it twice restores the original bytes
;   (mirroring vm_gsocket_decrypt_data, which simply calls the encryptor).
;   encode/decode v7 are ignored - V7 has no successor register for the key.
;
; JUNK (NONE):
;   Draws a PRNG value and burns 1-16 dummy ALU iterations on a scratch
;   host register. No VM registers, memory or flags are modified - the only
;   observable effect is timing noise for analysis evasion.
;
; DELAY (IMM8):  delay N
;   Busy-waits (N * 4096) + jitter iterations, where jitter is 0-4095 drawn
;   from the PRNG, so the same instruction never takes exactly the same time
;   twice (variable delay for timing-attack evasion). Bounded: worst case is
;   ~1M pause iterations (a few milliseconds). No architectural state change.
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

; Delay calibration (see the header)
%define DELAY_UNIT_SHIFT    12      ; iterations = units << 12 + jitter
%define DELAY_JITTER_MASK   0xFFF   ; jitter in [0, 4095]


; ============================================================================
; ENCODE - Rotating-XOR a Memory Region (0x83)
; DECODE - Reverse of ENCODE            (0x84)
; Format: 0x83/0x84 [register] [addr_low] [addr_high]
; The register holds the length, the NEXT register the 32-bit key. The actual
; byte count is written back to the register; FLAG_ZERO tracks the count.
; ============================================================================
opcode_encode:
opcode_decode:                      ; identical transform (involution) - see
                                    ; vm_gsocket_decrypt_data for the pattern
    push rbp
    mov rbp, rsp

    ; Load register number
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx rcx, byte [rbx]   ; zero-extend: stale upper bits would corrupt the index
    inc qword [vm_state_data + vm_state.pc]

    ; Validate register AND the key register that follows it
    cmp cl, NUM_VREGS - 1
    jge .done                   ; V7 has no successor for the key - ignore

    ; Load 16-bit region address
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx edx, word [rbx]
    add qword [vm_state_data + vm_state.pc], 2

    ; n = min(register length, memory remaining from addr)
    lea rax, [vm_state_data + vm_state.registers]
    mov r10, [rax + rcx*8]          ; requested length
    mov r11, VM_MEMORY_SIZE
    sub r11, rdx
    cmp r10, r11
    cmova r10, r11

    ; key32 = low 32 bits of V(x+1); the key register itself is preserved
    mov r8d, dword [rax + rcx*8 + 8]

    ; Region pointer
    mov rbx, vm_memory
    add rbx, rdx

    ; Rotating XOR: byte ^= key low byte, then ROR key32 by 1
    xor r9, r9
.crypt_loop:
    cmp r9, r10
    jge .crypt_done
    mov al, [rbx + r9]
    xor al, r8b
    mov [rbx + r9], al
    ror r8d, 1
    inc r9
    jmp .crypt_loop
.crypt_done:

    ; Write the actual byte count back to the register
    lea rax, [vm_state_data + vm_state.registers]
    mov [rax + rcx*8], r10

    ; Zero flag from the byte count
    test r10, r10
    jz .set_zero_flag
    and byte [vm_state_data + vm_state.flags], ~FLAG_ZERO
    jmp .done

.set_zero_flag:
    or byte [vm_state_data + vm_state.flags], FLAG_ZERO

.done:
    pop rbp
    ret

; ============================================================================
; JUNK - Insert Junk Work (0x85)
; Format: 0x85
; Burns a PRNG-chosen number of dummy ALU iterations. Touches no VM state.
; ============================================================================
opcode_junk:
    push rbp
    mov rbp, rsp

    call vm_get_random
    and rax, 0xF
    inc rax                         ; 1-16 junk iterations
    mov rcx, rax

    ; Scratch work seeded from live VM state but never stored back
    mov rax, [vm_state_data + vm_state.cycles]
    add rax, [vm_state_data + vm_state.pc]
.spin:
    ror rax, 7
    xor rax, rcx
    lea rax, [rax + rax*4]
    loop .spin

    pop rbp
    ret

; ============================================================================
; DELAY - Variable Timing Delay (0x86)
; Format: 0x86 [imm8]
; Spins (imm8 << DELAY_UNIT_SHIFT) + PRNG jitter iterations, then returns.
; Touches no VM state.
; ============================================================================
opcode_delay:
    push rbp
    mov rbp, rsp

    ; Load the imm8 operand (delay units)
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx rcx, byte [rbx]
    inc qword [vm_state_data + vm_state.pc]

    ; iterations = units << 12 + jitter (jitter makes every run unique)
    shl rcx, DELAY_UNIT_SHIFT
    push rcx
    call vm_get_random
    and rax, DELAY_JITTER_MASK
    pop rcx
    add rcx, rax
    jz .done                        ; delay 0 with zero jitter: no-op

.spin:
    pause
    dec rcx
    jnz .spin

.done:
    pop rbp
    ret
