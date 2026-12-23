; ============================================================================
; Virtual ESP Host Bridge
; Bridges VM-internal services to the host operating system (Linux x86-64)
; for the Virtual ESP Malware Lab
;
; In a deployed payload this layer is replaced by the stealth g-socket
; channel; for the lab it provides real console output so the VM's activity
; can be observed during demonstrations.
;
; Calling conventions:
;   vm_print_string:   [rsp+8] = NUL-terminated string
;   vm_print_formatted:[rsp+8] = format, [rsp+16..] = varargs (left-to-right)
;                      supports %d %s %x %X with optional 0<width> padding
;   vm_get_memory_stats: RAX = total bytes, RBX = used bytes
;   vm_heap_alloc:     RBX = size -> RAX = address (adapts to vm_alloc_heap)
;   vm_heap_free:      (adapts to vm_free_heap)
; ============================================================================

bits 64

global vm_print_string
global vm_print_formatted
global vm_get_memory_stats
global vm_heap_alloc
global vm_heap_free
global vm_file_open_read
global vm_host_file_read
global vm_host_file_close

extern vm_alloc_heap
extern vm_free_heap

%define SYS_READ 0
%define SYS_WRITE 1
%define SYS_OPEN 2
%define SYS_CLOSE 3
%define STDOUT    1

section .bss
fmt_buffer:  resb 1024                  ; Formatted output buffer
num_buffer:  resb 32                    ; Number conversion scratch

section .text

; ----------------------------------------------------------------------------
; vm_print_string - write a NUL-terminated string to stdout
; Input: [rsp+8] = string pointer
; ----------------------------------------------------------------------------
vm_print_string:
    push rbx
    push r12

    mov r12, [rsp + 8 + 16]             ; String pointer (2 pushes + ret addr)

    ; Compute string length
    xor rbx, rbx
.len_loop:
    cmp byte [r12 + rbx], 0
    je .len_done
    inc rbx
    jmp .len_loop
.len_done:

    ; write(STDOUT, string, length)
    mov rax, SYS_WRITE
    mov rdi, STDOUT
    mov rsi, r12
    mov rdx, rbx
    syscall

    pop r12
    pop rbx
    ret


; ----------------------------------------------------------------------------
; vm_print_formatted - minimal printf for the VM tools
; Input: [rsp+8] = format string, [rsp+16+] = varargs in left-to-right order
; ----------------------------------------------------------------------------
vm_print_formatted:
    push rbx
    push r12
    push r13
    push r14
    push r15

    mov r12, [rsp + 8 + 40]             ; Format pointer (5 pushes + ret addr)
    lea r13, [rsp + 16 + 40]            ; Current vararg slot
    lea r14, [fmt_buffer]               ; Output write cursor
    lea r15, [fmt_buffer + 1000]        ; Buffer limit

.parse_loop:
    mov al, [r12]
    test al, al
    jz .flush

    cmp al, '%'
    je .format_spec

    ; Literal character
    cmp r14, r15
    jae .flush
    mov [r14], al
    inc r14
    inc r12
    jmp .parse_loop

.format_spec:
    inc r12

    ; Optional zero-pad flag and width
    xor r8d, r8d                        ; Width = 0
    cmp byte [r12], '0'
    jne .read_width
    inc r12
.read_width:
    movzx eax, byte [r12]
    sub eax, '0'
    cmp eax, 9
    ja .width_done
    imul r8d, r8d, 10
    add r8d, eax
    inc r12
    jmp .read_width
.width_done:

    mov al, [r12]
    cmp al, 'd'
    je .emit_dec
    cmp al, 's'
    je .emit_str
    cmp al, 'x'
    je .emit_hex
    cmp al, 'X'
    je .emit_hex
    cmp al, '%'
    je .emit_percent

    ; Unknown specifier: print verbatim
    cmp r14, r15
    jae .flush
    mov byte [r14], '%'
    inc r14
    mov [r14], al
    inc r14
    inc r12
    jmp .parse_loop

.emit_percent:
    cmp r14, r15
    jae .flush
    mov byte [r14], '%'
    inc r14
    inc r12
    jmp .parse_loop

.emit_str:
    mov rsi, [r13]                      ; String vararg
    add r13, 8
.str_copy:
    mov al, [rsi]
    test al, al
    jz .str_done
    cmp r14, r15
    jae .flush
    mov [r14], al
    inc r14
    inc rsi
    jmp .str_copy
.str_done:
    inc r12
    jmp .parse_loop

.emit_dec:
    mov rax, [r13]                      ; Value vararg (signed)
    add r13, 8
    ; Handle sign
    test rax, rax
    jns .dec_convert
    cmp r14, r15
    jae .dec_neg_skip
    mov byte [r14], '-'
    inc r14
.dec_neg_skip:
    neg rax
.dec_convert:
    lea rsi, [num_buffer + 31]
    mov rbx, 10
    xor ecx, ecx                        ; Digit count
.dec_loop:
    xor rdx, rdx
    div rbx
    add dl, '0'
    dec rsi
    mov [rsi], dl
    inc ecx
    test rax, rax
    jnz .dec_loop
    jmp .pad_and_copy

.emit_hex:
    mov rax, [r13]                      ; Value vararg
    add r13, 8
    lea rsi, [num_buffer + 31]
    xor ecx, ecx                        ; Digit count
.hex_loop:
    mov rdx, rax
    and edx, 0x0F
    cmp edx, 10
    jb .hex_digit
    add edx, 'A' - 10 - '0'
.hex_digit:
    add dl, '0'
    dec rsi
    mov [rsi], dl
    inc ecx
    shr rax, 4
    jnz .hex_loop
    jmp .pad_and_copy

.pad_and_copy:
    ; Zero-pad to requested width
.pad_loop:
    cmp ecx, r8d
    jge .copy_digits
    cmp r14, r15
    jae .flush
    mov byte [r14], '0'
    inc r14
    inc ecx
    jmp .pad_loop
.copy_digits:
    mov al, [rsi]
    cmp r14, r15
    jae .flush
    mov [r14], al
    inc r14
    inc rsi
    dec ecx
    jnz .copy_digits

    inc r12
    jmp .parse_loop

.flush:
    ; write(STDOUT, fmt_buffer, r14 - fmt_buffer)
    lea rsi, [fmt_buffer]
    mov rdx, r14
    sub rdx, rsi
    test rdx, rdx
    jz .done
    mov rax, SYS_WRITE
    mov rdi, STDOUT
    syscall
.done:

    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; ----------------------------------------------------------------------------
; vm_get_memory_stats - report VM memory usage
; Output: RAX = total bytes (64KB), RBX = used bytes
; ----------------------------------------------------------------------------
vm_get_memory_stats:
    mov rax, 0x10000                    ; 64KB virtual address space
    xor rbx, rbx                        ; Used (heap starts empty)
    ret

; ----------------------------------------------------------------------------
; vm_heap_alloc / vm_heap_free - adapt kernel-style calls to the VM memory
; manager (vm_alloc_heap takes RSI = size and returns RAX = address)
; ----------------------------------------------------------------------------
vm_heap_alloc:
    mov rsi, rbx
    jmp vm_alloc_heap

vm_heap_free:
    jmp vm_free_heap

; ----------------------------------------------------------------------------
; vm_file_open_read - open a host file for reading (used by the program
; loader to bring external .vsp binaries into VM memory)
; Input: RDI = filename pointer
; Output: RAX = file descriptor, or negative errno on failure
; ----------------------------------------------------------------------------
vm_file_open_read:
    mov rax, SYS_OPEN
    ; rdi = filename (already set)
    xor rsi, rsi                        ; O_RDONLY
    xor rdx, rdx                        ; Mode (unused for read)
    syscall
    ret

; ----------------------------------------------------------------------------
; vm_host_file_read - read bytes from a host file descriptor
; (raw syscall counterpart for vm_file_open_read; vm_io.asm's vm_file_read
; is a VM-fd-table stub that returns no data, so the program loader uses
; this host-backed version instead)
; Input: RDI = file descriptor, RSI = buffer, RDX = max bytes
; Output: RAX = bytes read, or negative errno on failure
; ----------------------------------------------------------------------------
vm_host_file_read:
    mov rax, SYS_READ
    syscall
    ret

; ----------------------------------------------------------------------------
; vm_host_file_close - close a host file descriptor
; Input: RDI = file descriptor
; Output: RAX = 0 on success, negative errno on failure
; ----------------------------------------------------------------------------
vm_host_file_close:
    mov rax, SYS_CLOSE
    syscall
    ret
