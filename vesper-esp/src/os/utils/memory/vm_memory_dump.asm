; Virtual ESP Memory Dump Module
; Provides memory dumping and ASCII display functionality
; for the Virtual ESP Malware Lab

%ifndef VM_MEMORY_DUMP_ASM
%define VM_MEMORY_DUMP_ASM

; Memory dump constants
MEM_DUMP_WIDTH      equ 16            ; Bytes per line in memory dump
MAX_DUMP_SIZE       equ 4096          ; Maximum bytes to dump at once

section .text

; External function declarations
extern vm_print_formatted
extern vm_print_string

; Dump memory contents
; Input: RAX = start address, RBX = length
; Output: None (prints to console)
global vm_mem_dump
vm_mem_dump:
    push rbp
    mov rbp, rsp
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    
    ; Validate parameters
    cmp rbx, 0
    jle .invalid_params
    cmp rbx, MAX_DUMP_SIZE
    ja .too_large
    
    mov rsi, rax                        ; Start address
    mov rcx, rbx                        ; Length
    
    ; Print header
    push rsi
    push qword MSG_MEM_DUMP_HEADER
    call vm_print_formatted
    add rsp, 16
    
    ; Print address header
    push qword MSG_MEM_DUMP_ADDR_HDR
    call vm_print_string
    add rsp, 8
    
    ; Dump memory in lines
.dump_loop:
    cmp rcx, 0
    je .dump_done
    
    ; Print address
    push rsi
    push qword MSG_MEM_DUMP_ADDR
    call vm_print_formatted
    add rsp, 16
    
    ; Print hex bytes
    mov rdx, MEM_DUMP_WIDTH
    cmp rcx, rdx
    jl .partial_line
    mov rdx, MEM_DUMP_WIDTH
    
.partial_line:
    mov rdi, rsi
    mov rbx, rdx
    
.hex_loop:
    cmp rbx, 0
    je .hex_done
    
    lodsb                               ; Load byte from [RSI] into AL
    push rax
    push qword MSG_MEM_DUMP_BYTE
    call vm_print_formatted
    add rsp, 16
    
    dec rbx
    loop .hex_loop
    
.hex_done:
    ; Print ASCII representation
    push rsi
    sub rsi, rdx
    mov rcx, rdx
    call vm_print_ascii
    add rsp, 8
    
    ; Print newline
    push qword MSG_NEWLINE
    call vm_print_string
    add rsp, 8
    
    ; Update counters
    sub rcx, rdx
    jmp .dump_loop
    
.dump_done:
    ; Print footer
    push qword MSG_MEM_DUMP_FOOTER
    call vm_print_string
    add rsp, 8
    
.invalid_params:
.too_large:
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    pop rbp
    ret

; Print ASCII representation of memory
; Input: RSI = memory address, RCX = length
; Output: None
vm_print_ascii:
    push rax
    push rcx
    push rsi
    
    mov rdx, rcx                        ; Save length
    
.ascii_loop:
    cmp rdx, 0
    je .ascii_done
    
    lodsb
    
    ; Check if printable
    cmp al, 32
    jl .print_dot
    cmp al, 126
    jg .print_dot
    
    ; Printable character
    push rax
    push qword MSG_MEM_DUMP_CHAR
    call vm_print_formatted
    add rsp, 16
    jmp .next_char
    
.print_dot:
    ; Non-printable character
    push qword MSG_MEM_DUMP_DOT
    call vm_print_string
    add rsp, 8
    
.next_char:
    dec rdx
    jmp .ascii_loop
    
.ascii_done:
    pop rsi
    pop rcx
    pop rax
    ret

; String constants
MSG_MEM_DUMP_HEADER     db "Memory dump from 0x%x, length %d bytes", 10, 0
MSG_MEM_DUMP_ADDR_HDR   db "Address    00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F  |ASCII|", 10, 0
MSG_MEM_DUMP_ADDR       db "0x%016x ", 0
MSG_MEM_DUMP_BYTE       db "%02x ", 0
MSG_MEM_DUMP_CHAR       db "%c", 0
MSG_MEM_DUMP_DOT        db ".", 0
MSG_MEM_DUMP_FOOTER     db "Dump complete", 10, 0
MSG_NEWLINE            db 10, 0

%endif ; VM_MEMORY_DUMP_ASM
