; ============================================================================
; Virtual ESP Crypto Operations Module
; Real AES-256 and toy-RSA instructions for the Virtual ESP VM (0xA0-0xA5)
; ============================================================================
;
; AES-256 (AES_INIT / AES_ENCRYPT / AES_DECRYPT):
;   aes_init v0        - V0 holds the addr16 of a 32-byte key; expands the
;                        240-byte round-key schedule into the module context.
;                        V0 <- 0 on success, -1 if the address is bad.
;   aes_encrypt v0,[a] - V0 = byte length; encrypts memory[a..a+n) in place,
;                        CBC mode with a zero IV (deterministic, so DECODE-
;                        style involution testing works); n is clamped to the
;                        address space and rounded DOWN to a 16-byte multiple
;                        (padding is the caller's problem). V0 <- n.
;   aes_decrypt v0,[a] - identical shape, inverse cipher. Requires aes_init.
;   Byte-identical to a reference AES-256-CBC/zero-IV implementation (the
;   Crypter tab uses AES-256-CBC with a random IV + PKCS7 on files; these
;   opcodes expose the raw block-chained cipher inside VM memory).
;
; Toy RSA (RSA_INIT / RSA_ENCRYPT / RSA_DECRYPT):
;   rsa_init v0        - V0 holds the addr16 of three qwords [n, e, d];
;                        n must be >= 2. V0 <- 0 on success, -1 otherwise.
;   rsa_encrypt v0,[a] - V0 = block count; each 8-byte block m (< n) becomes
;                        m^e mod n via real square-and-multiply modexp with
;                        128-bit intermediate products (mul/div). V0 <- count
;                        processed, -1 if a block is >= n or no rsa_init.
;   rsa_decrypt v0,[a] - same with d. Small-modulus RSA for the lab: the
;                        math is exact, the parameters are teaching-sized.
;
; ============================================================================

bits 64
section .text

%include "config/isa_config.asm"
%include "config/vm_config.asm"
%include "data/externs.asm"

; ============================================================================
; mc_store_result - write R8 to V[rcx] and track FLAG_ZERO (local convention)
; ============================================================================
mc_store_result:
    lea rax, [vm_state_data + vm_state.registers]
    mov [rax + rcx*8], r8
    test r8, r8
    jz .zero
    and byte [vm_state_data + vm_state.flags], ~FLAG_ZERO
    ret
.zero:
    or byte [vm_state_data + vm_state.flags], FLAG_ZERO
    ret

; ============================================================================
; mc_gfmul - GF(2^8) multiply, AES polynomial 0x11B
; In: AL = a, CL = b.  Out: AL = a (*) b.  Preserves rcx and r8-r11.
; ============================================================================
mc_gfmul:
    push r8
    push r9
    mov r8b, al                 ; a
    mov r9b, cl                 ; b
    xor al, al                  ; accumulator
.loop:
    test r9b, 1
    jz .no_add
    xor al, r8b
.no_add:
    shl r8b, 1                  ; xtime
    jnc .no_reduce
    xor r8b, 0x1B
.no_reduce:
    shr r9b, 1
    jnz .loop
    pop r9
    pop r8
    ret

; xor-accumulate macro: %1 byte register, %2 multiplier, %3 accumulator reg8
%macro GFMUL_XOR 3
    mov al, %1
    mov cl, %2
    call mc_gfmul
    xor %3, al
%endmacro

; ============================================================================
; mc_sub_eax - apply the AES S-box to each byte of EAX (for key expansion)
; Preserves everything except RAX.
; ============================================================================
mc_sub_eax:
    push rbx
    push rcx
    lea rbx, [mc_aes_sbox]
    movzx ecx, al
    mov al, [rbx + rcx]
    movzx ecx, ah
    mov ah, [rbx + rcx]
    ror eax, 16
    movzx ecx, al
    mov al, [rbx + rcx]
    movzx ecx, ah
    mov ah, [rbx + rcx]
    rol eax, 16
    pop rcx
    pop rbx
    ret

; ============================================================================
; Block primitive helpers. RSI = 16-byte block for all of them.
; Clobbers: rax, rcx, rdx(arg), rdi, r8-r11.  Preserves: rbx, r12-r15.
; ============================================================================

; SubBytes / InvSubBytes
mc_sub_bytes:
    lea r11, [mc_aes_sbox]
    xor ecx, ecx
.loop:
    movzx eax, byte [rsi + rcx]
    mov al, [r11 + rax]
    mov [rsi + rcx], al
    inc ecx
    cmp ecx, 16
    jb .loop
    ret

mc_inv_sub_bytes:
    lea r11, [mc_aes_inv_sbox]
    xor ecx, ecx
.loop:
    movzx eax, byte [rsi + rcx]
    mov al, [r11 + rax]
    mov [rsi + rcx], al
    inc ecx
    cmp ecx, 16
    jb .loop
    ret

; ShiftRows: state byte i (col = i>>2, row = i&3) <- old[((c + r) & 3)*4 + r]
mc_shift_rows:
    lea rdi, [mc_aes_tmp]
    xor ecx, ecx
.copy:
    mov al, [rsi + rcx]
    mov [rdi + rcx], al
    inc ecx
    cmp ecx, 16
    jb .copy
    xor ecx, ecx
.loop:
    mov r8, rcx
    shr r8, 2                   ; column
    mov r9, rcx
    and r9, 3                   ; row
    lea r10, [r8 + r9]
    and r10, 3
    lea r10, [r9 + r10*4]
    mov al, [rdi + r10]
    mov [rsi + rcx], al
    inc ecx
    cmp ecx, 16
    jb .loop
    ret

; InvShiftRows: state byte i <- old[((c - r) & 3)*4 + r]
mc_inv_shift_rows:
    lea rdi, [mc_aes_tmp]
    xor ecx, ecx
.copy:
    mov al, [rsi + rcx]
    mov [rdi + rcx], al
    inc ecx
    cmp ecx, 16
    jb .copy
    xor ecx, ecx
.loop:
    mov r8, rcx
    shr r8, 2                   ; column
    mov r9, rcx
    and r9, 3                   ; row
    mov r10, r8
    sub r10, r9
    and r10, 3
    lea r10, [r9 + r10*4]
    mov al, [rdi + r10]
    mov [rsi + rcx], al
    inc ecx
    cmp ecx, 16
    jb .loop
    ret

; AddRoundKey: RDX = round-key pointer (16 bytes)
mc_ark:
    xor ecx, ecx
.loop:
    mov al, [rdx + rcx]
    xor [rsi + rcx], al
    inc ecx
    cmp ecx, 16
    jb .loop
    ret

; MixColumns, one column at RDI (forward: 2 3 1 1 rotation)
mc_mix_column:
    push rbx
    mov r8b, [rdi]              ; a0
    mov r9b, [rdi + 1]          ; a1
    mov r10b, [rdi + 2]         ; a2
    mov r11b, [rdi + 3]         ; a3
    xor bl, bl
    GFMUL_XOR r8b, 2, bl
    GFMUL_XOR r9b, 3, bl
    GFMUL_XOR r10b, 1, bl
    GFMUL_XOR r11b, 1, bl
    mov [mc_col_out + 0], bl
    xor bl, bl
    GFMUL_XOR r8b, 1, bl
    GFMUL_XOR r9b, 2, bl
    GFMUL_XOR r10b, 3, bl
    GFMUL_XOR r11b, 1, bl
    mov [mc_col_out + 1], bl
    xor bl, bl
    GFMUL_XOR r8b, 1, bl
    GFMUL_XOR r9b, 1, bl
    GFMUL_XOR r10b, 2, bl
    GFMUL_XOR r11b, 3, bl
    mov [mc_col_out + 2], bl
    xor bl, bl
    GFMUL_XOR r8b, 3, bl
    GFMUL_XOR r9b, 1, bl
    GFMUL_XOR r10b, 1, bl
    GFMUL_XOR r11b, 2, bl
    mov [mc_col_out + 3], bl
    mov eax, [mc_col_out]
    mov [rdi], eax
    pop rbx
    ret

; InvMixColumns, one column at RDI (inverse: 14 11 13 9 rotation)
mc_inv_mix_column:
    push rbx
    mov r8b, [rdi]
    mov r9b, [rdi + 1]
    mov r10b, [rdi + 2]
    mov r11b, [rdi + 3]
    xor bl, bl
    GFMUL_XOR r8b, 14, bl
    GFMUL_XOR r9b, 11, bl
    GFMUL_XOR r10b, 13, bl
    GFMUL_XOR r11b, 9, bl
    mov [mc_col_out + 0], bl
    xor bl, bl
    GFMUL_XOR r8b, 9, bl
    GFMUL_XOR r9b, 14, bl
    GFMUL_XOR r10b, 11, bl
    GFMUL_XOR r11b, 13, bl
    mov [mc_col_out + 1], bl
    xor bl, bl
    GFMUL_XOR r8b, 13, bl
    GFMUL_XOR r9b, 9, bl
    GFMUL_XOR r10b, 14, bl
    GFMUL_XOR r11b, 11, bl
    mov [mc_col_out + 2], bl
    xor bl, bl
    GFMUL_XOR r8b, 11, bl
    GFMUL_XOR r9b, 13, bl
    GFMUL_XOR r10b, 9, bl
    GFMUL_XOR r11b, 14, bl
    mov [mc_col_out + 3], bl
    mov eax, [mc_col_out]
    mov [rdi], eax
    pop rbx
    ret

mc_mix_columns:
    push rdi
    lea rdi, [rsi]
    call mc_mix_column
    lea rdi, [rsi + 4]
    call mc_mix_column
    lea rdi, [rsi + 8]
    call mc_mix_column
    lea rdi, [rsi + 12]
    call mc_mix_column
    pop rdi
    ret

mc_inv_mix_columns:
    push rdi
    lea rdi, [rsi]
    call mc_inv_mix_column
    lea rdi, [rsi + 4]
    call mc_inv_mix_column
    lea rdi, [rsi + 8]
    call mc_inv_mix_column
    lea rdi, [rsi + 12]
    call mc_inv_mix_column
    pop rdi
    ret


; ============================================================================
; mc_aes_expand - AES-256 key expansion. RSI = 32-byte key pointer.
; Fills mc_aes_rk with 60 words (240 bytes). Clobbers rax, rcx, rdx, r9-r11.
; ============================================================================
mc_aes_expand:
    lea rdi, [mc_aes_rk]
    xor ecx, ecx
.copy:
    mov al, [rsi + rcx]
    mov [rdi + rcx], al
    inc ecx
    cmp ecx, 32
    jb .copy
    mov r10, 8                  ; word index i = 8..59
.loop:
    cmp r10, 60
    jae .done
    mov eax, [rdi + r10*4 - 4]  ; temp = w[i-1]
    mov rdx, r10
    and edx, 7
    jnz .maybe_sub
    ror eax, 8                  ; RotWord: [b0,b1,b2,b3] -> [b1,b2,b3,b0]
    call mc_sub_eax             ; SubWord
    mov r9, r10
    shr r9, 3
    lea r11, [mc_aes_rcon]
    movzx r9d, byte [r11 + r9]
    xor eax, r9d                ; ^ Rcon[i/8] (low byte)
    jmp .store
.maybe_sub:
    cmp edx, 4
    jne .store
    call mc_sub_eax             ; SubWord for i%8==4 (AES-256 only)
.store:
    mov edx, [rdi + r10*4 - 32] ; w[i-8]
    xor eax, edx
    mov [rdi + r10*4], eax
    inc r10
    jmp .loop
.done:
    ret

; ============================================================================
; mc_aes_encrypt_block / mc_aes_decrypt_block - RSI = 16-byte block, in place.
; Preserves rbx, r12-r15.
; ============================================================================
mc_aes_encrypt_block:
    push r12
    push r13
    mov r12, rsi
    lea rdx, [mc_aes_rk]        ; round 0 key
    call mc_ark
    mov r13, 1
.round:
    mov rsi, r12
    call mc_sub_bytes
    mov rsi, r12
    call mc_shift_rows
    mov rsi, r12
    call mc_mix_columns
    mov rsi, r12
    mov rdx, r13
    shl rdx, 4
    lea rax, [mc_aes_rk]
    add rdx, rax
    call mc_ark
    inc r13
    cmp r13, 14
    jb .round
    mov rsi, r12                ; final round: no MixColumns
    call mc_sub_bytes
    mov rsi, r12
    call mc_shift_rows
    mov rsi, r12
    lea rdx, [mc_aes_rk + 224]  ; round 14 key
    call mc_ark
    pop r13
    pop r12
    ret

mc_aes_decrypt_block:
    push r12
    push r13
    mov r12, rsi
    lea rdx, [mc_aes_rk + 224]  ; round 14 key
    call mc_ark
    mov r13, 13
.round:
    mov rsi, r12
    call mc_inv_shift_rows
    mov rsi, r12
    call mc_inv_sub_bytes
    mov rsi, r12
    mov rdx, r13
    shl rdx, 4
    lea rax, [mc_aes_rk]
    add rdx, rax
    call mc_ark
    mov rsi, r12
    call mc_inv_mix_columns
    dec r13
    jnz .round
    mov rsi, r12
    call mc_inv_shift_rows
    mov rsi, r12
    call mc_inv_sub_bytes
    mov rsi, r12
    lea rdx, [mc_aes_rk]        ; round 0 key
    call mc_ark
    pop r13
    pop r12
    ret


; ============================================================================
; AES_INIT - Expand a 32-byte Key (0xA0)
; Format: 0xA0 [register]   (register holds the key's addr16)
; Vx <- 0 on success, -1 on a bad address. FLAG_ZERO tracks the result.
; ============================================================================
opcode_aes_init:
    push rbp
    mov rbp, rsp

    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    movzx rcx, byte [rbx + rax]
    inc qword [vm_state_data + vm_state.pc]

    cmp cl, NUM_VREGS
    jge .done

    mov r15, rcx
    lea rax, [vm_state_data + vm_state.registers]
    mov rdx, [rax + rcx*8]          ; key address
    cmp rdx, VM_MEMORY_SIZE - 32
    ja .err

    mov rbx, vm_memory
    lea rsi, [rbx + rdx]
    call mc_aes_expand
    mov byte [mc_aes_valid], 1
    xor r8, r8
    jmp .store
.err:
    mov r8, -1
.store:
    mov rcx, r15
    call mc_store_result
.done:
    pop rbp
    ret

; ============================================================================
; AES_ENCRYPT / AES_DECRYPT - CBC Region Crypt (0xA1 / 0xA2)
; Format: 0xA1/0xA2 [register] [addr_low] [addr_high]
; Vx = byte length; n = min(length, memory remaining) rounded down to a
; 16-byte multiple is processed in place. Vx <- n, -1 without aes_init.
; Register use in the region loops: r15 = operand reg, r14 = n, r12 = offset,
; rbx = region base (all preserved across the block helpers).
; ============================================================================
opcode_aes_encrypt:
    push rbp
    mov rbp, rsp

    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    movzx rcx, byte [rbx + rax]
    movzx edx, word [rbx + rax + 1]
    add qword [vm_state_data + vm_state.pc], 3

    cmp cl, NUM_VREGS
    jge .done

    mov r15, rcx
    cmp byte [mc_aes_valid], 0
    je .err

    lea rax, [vm_state_data + vm_state.registers]
    mov r14, [rax + rcx*8]          ; byte length
    mov r11, VM_MEMORY_SIZE
    sub r11, rdx
    cmp r14, r11
    cmova r14, r11
    and r14, -16                    ; whole blocks only

    mov rbx, vm_memory
    add rbx, rdx
    xor r12, r12
.block:
    cmp r12, r14
    jae .fin
    test r12, r12
    jz .no_chain
    lea r11, [rbx + r12]            ; block base
    xor r10, r10                    ; CBC: block ^= previous ciphertext
.chain:
    mov al, [r11 + r10 - 16]
    xor [r11 + r10], al
    inc r10
    cmp r10, 16
    jb .chain
.no_chain:
    lea rsi, [rbx + r12]
    call mc_aes_encrypt_block
    add r12, 16
    jmp .block
.fin:
    mov r8, r14
    jmp .store
.err:
    mov r8, -1
.store:
    mov rcx, r15
    call mc_store_result
.done:
    pop rbp
    ret

opcode_aes_decrypt:
    push rbp
    mov rbp, rsp

    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    movzx rcx, byte [rbx + rax]
    movzx edx, word [rbx + rax + 1]
    add qword [vm_state_data + vm_state.pc], 3

    cmp cl, NUM_VREGS
    jge .done

    mov r15, rcx
    cmp byte [mc_aes_valid], 0
    je .err

    lea rax, [vm_state_data + vm_state.registers]
    mov r14, [rax + rcx*8]
    mov r11, VM_MEMORY_SIZE
    sub r11, rdx
    cmp r14, r11
    cmova r14, r11
    and r14, -16

    mov rbx, vm_memory
    add rbx, rdx
    xor r12, r12
.block:
    cmp r12, r14
    jae .fin
    lea r11, [rbx + r12]            ; block base
    xor r10, r10                    ; save the ciphertext block first
.save:
    mov al, [r11 + r10]
    mov [mc_cbc_cur + r10], al
    inc r10
    cmp r10, 16
    jb .save
    lea rsi, [rbx + r12]
    call mc_aes_decrypt_block
    test r12, r12
    jz .update
    lea r11, [rbx + r12]            ; block base
    xor r10, r10                    ; CBC: block ^= previous ciphertext
.chain:
    mov al, [mc_cbc_prev + r10]
    xor [r11 + r10], al
    inc r10
    cmp r10, 16
    jb .chain
.update:
    xor r10, r10                    ; prev = saved ciphertext
.upd:
    mov al, [mc_cbc_cur + r10]
    mov [mc_cbc_prev + r10], al
    inc r10
    cmp r10, 16
    jb .upd
    add r12, 16
    jmp .block
.fin:
    mov r8, r14
    jmp .store
.err:
    mov r8, -1
.store:
    mov rcx, r15
    call mc_store_result
.done:
    pop rbp
    ret


; ============================================================================
; mc_modexp - RDI = base, RSI = exponent, RDX = modulus -> RAX = base^exp mod m
; Square-and-multiply with 128-bit intermediates (mul/div). Modulus >= 2
; (enforced by rsa_init). Preserves rbx, r12-r15.
; ============================================================================
mc_modexp:
    push r8
    push r9
    push r10
    push r11
    mov r11, rdx                ; modulus
    mov r10, rsi                ; exponent
    mov rax, rdi                ; base %= modulus (keeps div from overflowing)
    xor edx, edx
    div r11
    mov r9, rdx
    mov r8, 1                   ; result
.loop:
    test r10, 1
    jz .square
    mov rax, r8
    mul r9                      ; rdx:rax = result * base (< mod^2)
    div r11
    mov r8, rdx
.square:
    mov rax, r9
    mul r9
    div r11
    mov r9, rdx
    shr r10, 1
    jnz .loop
    mov rax, r8
    pop r11
    pop r10
    pop r9
    pop r8
    ret

; ============================================================================
; RSA_INIT - Load [n, e, d] Key Material (0xA3)
; Format: 0xA3 [register]   (register holds the addr16 of three qwords)
; Vx <- 0 on success, -1 on a bad address or modulus < 2.
; ============================================================================
opcode_rsa_init:
    push rbp
    mov rbp, rsp

    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    movzx rcx, byte [rbx + rax]
    inc qword [vm_state_data + vm_state.pc]

    cmp cl, NUM_VREGS
    jge .done

    mov r15, rcx
    lea rax, [vm_state_data + vm_state.registers]
    mov rdx, [rax + rcx*8]
    cmp rdx, VM_MEMORY_SIZE - 24
    ja .err

    mov rbx, vm_memory
    lea rsi, [rbx + rdx]
    mov rax, [rsi]              ; n
    cmp rax, 2
    jb .err
    mov [mc_rsa_n], rax
    mov rax, [rsi + 8]          ; e
    mov [mc_rsa_e], rax
    mov rax, [rsi + 16]         ; d
    mov [mc_rsa_d], rax
    mov byte [mc_rsa_valid], 1
    xor r8, r8
    jmp .store
.err:
    mov r8, -1
.store:
    mov rcx, r15
    call mc_store_result
.done:
    pop rbp
    ret

; ============================================================================
; RSA_ENCRYPT / RSA_DECRYPT - Block Modexp (0xA4 / 0xA5)
; Format: 0xA4/0xA5 [register] [addr_low] [addr_high]
; Vx = block count; each 8-byte block m becomes m^e mod n (or m^d mod n),
; in place. Vx <- blocks processed, -1 on a block >= n or no rsa_init.
; ============================================================================
opcode_rsa_encrypt:
    push rbp
    mov rbp, rsp
    xor r13, r13                ; exponent: e
    jmp mc_rsa_crypt_entry

opcode_rsa_decrypt:
    push rbp
    mov rbp, rsp
    mov r13, 1                  ; exponent: d

mc_rsa_crypt_entry:
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    movzx rcx, byte [rbx + rax]
    movzx edx, word [rbx + rax + 1]
    add qword [vm_state_data + vm_state.pc], 3

    cmp cl, NUM_VREGS
    jge .done

    mov r15, rcx
    cmp byte [mc_rsa_valid], 0
    je .err

    lea rax, [vm_state_data + vm_state.registers]
    mov r14, [rax + rcx*8]      ; block count
    mov r11, VM_MEMORY_SIZE
    sub r11, rdx
    shr r11, 3
    cmp r14, r11
    cmova r14, r11

    mov rbx, vm_memory
    add rbx, rdx
    mov rax, [mc_rsa_e]         ; select exponent
    test r13, r13
    jz .exp_ok
    mov rax, [mc_rsa_d]
.exp_ok:
    mov r13, rax
    xor r12, r12
.block:
    cmp r12, r14
    jae .fin
    mov rdi, [rbx + r12*8]
    cmp rdi, [mc_rsa_n]
    jae .err                    ; message representative out of range
    mov rsi, r13
    mov rdx, [mc_rsa_n]
    call mc_modexp
    mov [rbx + r12*8], rax
    inc r12
    jmp .block
.fin:
    mov r8, r14
    jmp .store
.err:
    mov r8, -1
.store:
    mov rcx, r15
    call mc_store_result
.done:
    pop rbp
    ret


; ============================================================================
; Data Section - S-boxes (generated: GF(2^8) inverse + affine transform),
; Rcon, crypto contexts
; ============================================================================

section .rodata
    mc_aes_sbox:
    db 0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76
    db 0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0
    db 0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15
    db 0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75
    db 0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84
    db 0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf
    db 0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8
    db 0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2
    db 0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73
    db 0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb
    db 0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79
    db 0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08
    db 0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a
    db 0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e
    db 0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf
    db 0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
    mc_aes_inv_sbox:
    db 0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb
    db 0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb
    db 0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e
    db 0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25
    db 0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92
    db 0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84
    db 0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06
    db 0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b
    db 0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73
    db 0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e
    db 0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b
    db 0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4
    db 0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f
    db 0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef
    db 0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61
    db 0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
    ; AES round constants (index 1..7 used by AES-256 expansion)
    mc_aes_rcon:
    db 0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40

section .data
    mc_aes_valid: db 0
    mc_rsa_valid: db 0
    mc_rsa_n:     dq 0
    mc_rsa_e:     dq 0
    mc_rsa_d:     dq 0

section .bss
    mc_aes_rk:    resb 240      ; expanded AES-256 round keys (60 words)
    mc_aes_tmp:   resb 16       ; ShiftRows scratch
    mc_col_out:   resb 4        ; MixColumns output scratch
    mc_cbc_prev:  resb 16       ; CBC previous ciphertext block
    mc_cbc_cur:   resb 16       ; CBC current ciphertext block
