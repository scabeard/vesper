; Virtual ESP Memory Inspection Tools
; Provides memory analysis, debugging, and manipulation utilities
; for the Virtual ESP Malware Lab

%ifndef VM_MEMORY_TOOLS_ASM
%define VM_MEMORY_TOOLS_ASM

; Include kernel and memory definitions
%include "vm_kernel.asm"
%include "../modules/memory/vm_memory.asm"

; External references (resolved by the host bridge at link time)
extern vm_get_memory_stats

; Memory tool constants
MEM_DUMP_WIDTH      equ 16            ; Bytes per line in memory dump
HEX_DIGITS          equ 8             ; Hex digits for addresses
MAX_DUMP_SIZE       equ 4096          ; Maximum bytes to dump at once

; Memory analysis flags
MEM_FLAG_FREE       equ 0x00          ; Free memory block
MEM_FLAG_ALLOCATED  equ 0x01          ; Allocated memory block
MEM_FLAG_SYSTEM     equ 0x02          ; System reserved memory
MEM_FLAG_CODE       equ 0x04          ; Code memory
MEM_FLAG_DATA       equ 0x08          ; Data memory
MEM_FLAG_STACK      equ 0x10          ; Stack memory
MEM_FLAG_HEAP       equ 0x20          ; Heap memory

; Memory pattern types
PATTERN_ZERO        equ 0x00          ; All zeros
PATTERN_FF          equ 0xFF          ; All 0xFF
PATTERN_AA          equ 0xAA          ; Alternating 0xAA
PATTERN_55          equ 0x55          ; Alternating 0x55
PATTERN_INC         equ 0x01          ; Incrementing pattern

section .data

; Memory analysis results
mem_analysis:
    dq 0                              ; Total memory
    dq 0                              ; Used memory
    dq 0                              ; Free memory
    dq 0                              ; Number of free blocks
    dq 0                              ; Number of allocated blocks
    dq 0                              ; Largest free block
    dq 0                              ; Smallest free block

; Pattern detection results
pattern_results:
    times 256 dq 0                    ; Count of each byte value

section .text

; Initialize memory tools
; Input: None
; Output: None
vm_memory_tools_init:
    push rbp
    mov rbp, rsp
    
    ; Initialize analysis data
    mov dword [mem_analysis], 0
    mov dword [mem_analysis + 4], 0
    mov dword [mem_analysis + 8], 0
    mov dword [mem_analysis + 12], 0
    mov dword [mem_analysis + 16], 0
    mov dword [mem_analysis + 20], 0
    mov dword [mem_analysis + 24], 0
    
    ; Clear pattern results
    mov ecx, 256
    mov edi, pattern_results
    xor eax, eax
    rep stosd
    
    mov eax, 1                          ; Success
    
    pop rbp
    ret

; Dump memory contents
; Input: RAX = start address, RBX = length
; Output: None (prints to console)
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

; Analyze memory usage
; Input: None
; Output: None (updates mem_analysis)
vm_mem_analyze:
    push rbp
    mov rbp, rsp
    push rax
    push rbx
    push rcx
    push rdx
    
    ; Get memory statistics from heap manager
    call vm_get_memory_stats
    
    ; Store results
    mov [mem_analysis], rax             ; Total memory
    mov [mem_analysis + 8], rbx         ; Used memory
    mov [mem_analysis + 16], rcx        ; Free memory
    
    ; Count free and allocated blocks
    call vm_count_memory_blocks
    
    ; Find largest and smallest free blocks
    call vm_find_free_blocks
    
    ; Print analysis results
    call vm_print_memory_analysis
    
.cleanup:
    pop rdx
    pop rcx
    pop rbx
    pop rax
    pop rbp
    ret

; Count memory blocks
; Input: None
; Output: Updates mem_analysis
vm_count_memory_blocks:
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    
    ; This would iterate through the heap structure
    ; For now, simulate with basic calculations
    mov eax, [mem_analysis]             ; Total memory
    mov ebx, [mem_analysis + 4]         ; Used memory
    mov ecx, [mem_analysis + 8]         ; Free memory
    
    ; Estimate block counts (simplified)
    mov [mem_analysis + 12], dword 1    ; Free blocks (estimate)
    mov [mem_analysis + 16], dword 1    ; Allocated blocks (estimate)
    
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    ret

; Find free blocks
; Input: None
; Output: Updates mem_analysis
vm_find_free_blocks:
    push rax
    
    ; Set largest and smallest free blocks
    mov eax, [mem_analysis + 8]         ; Free memory
    mov [mem_analysis + 20], eax        ; Largest free block
    mov [mem_analysis + 24], eax        ; Smallest free block (simplified)
    
    pop rax
    ret

; Print memory analysis results
; Input: None
; Output: None
vm_print_memory_analysis:
    push rax
    push rbx
    push rcx
    push rdx
    
    ; Print header
    push dword MSG_MEM_ANALYSIS_HEADER
    call vm_print_string
    add rsp, 8
    
    ; Print total memory
    mov eax, [mem_analysis]
    push rax
    push dword MSG_MEM_TOTAL
    call vm_print_formatted
    add rsp, 16
    
    ; Print used memory
    mov eax, [mem_analysis + 4]
    push rax
    push dword MSG_MEM_USED
    call vm_print_formatted
    add rsp, 16
    
    ; Print free memory
    mov eax, [mem_analysis + 8]
    push rax
    push dword MSG_MEM_FREE
    call vm_print_formatted
    add rsp, 16
    
    ; Print block counts
    mov eax, [mem_analysis + 12]
    push rax
    push dword MSG_MEM_FREE_BLOCKS
    call vm_print_formatted
    add rsp, 16
    
    mov eax, [mem_analysis + 16]
    push rax
    push dword MSG_MEM_ALLOC_BLOCKS
    call vm_print_formatted
    add rsp, 16
    
    ; Print largest free block
    mov eax, [mem_analysis + 20]
    push rax
    push dword MSG_MEM_LARGEST_FREE
    call vm_print_formatted
    add rsp, 16
    
    ; Print footer
    push dword MSG_MEM_ANALYSIS_FOOTER
    call vm_print_string
    add rsp, 8
    
    pop rdx
    pop rcx
    pop rbx
    pop rax
    ret

; Search memory for pattern
; Input: EAX = pattern, EBX = start address, ECX = length
; Output: EAX = number of matches found
vm_mem_search:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    
    mov esi, ebx                        ; Start address
    mov edx, ecx                        ; Length
    mov edi, eax                        ; Pattern
    xor eax, eax                        ; Match count
    
.search_loop:
    cmp edx, 0
    je .search_done
    
    cmp byte [esi], dil                 ; Compare with pattern
    jne .next_byte
    
    inc eax                             ; Found match
    
.next_byte:
    inc esi
    dec edx
    jmp .search_loop
    
.search_done:
    ; Print results
    push rax
    push dword MSG_MEM_SEARCH_FOUND
    call vm_print_formatted
    add rsp, 16
    
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret

; Fill memory with pattern
; Input: EAX = start address, EBX = length, ECX = pattern
; Output: None
vm_mem_fill:
    push rbp
    mov rbp, rsp
    push rax
    push rbx
    push rcx
    push rdx
    push rdi
    
    mov edi, eax                        ; Start address
    mov edx, ebx                        ; Length
    mov al, cl                          ; Pattern byte
    
    ; Fill memory
    mov ecx, edx
    rep stosb
    
    ; Print results
    push rbx
    push rax
    push dword MSG_MEM_FILL_DONE
    call vm_print_formatted
    add rsp, 24
    
.cleanup:
    pop rdi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    pop rbp
    ret

; Compare memory regions
; Input: EAX = address1, EBX = address2, ECX = length
; Output: EAX = 0 if equal, 1 if different
vm_mem_compare:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    
    mov esi, eax                        ; First address
    mov edi, ebx                        ; Second address
    mov ecx, ecx                        ; Length
    
    ; Compare memory
    repe cmpsb
    
    ; Check result
    jz .memory_equal
    
    mov eax, 1                          ; Different
    jmp .compare_done
    
.memory_equal:
    mov eax, 0                          ; Equal
    
.compare_done:
    ; Print results
    push rax
    push dword MSG_MEM_COMPARE_RESULT
    call vm_print_formatted
    add rsp, 16
    
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret

; Detect memory patterns
; Input: EAX = start address, EBX = length
; Output: None (updates pattern_results)
vm_mem_detect_patterns:
    push rbp
    mov rbp, rsp
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    
    mov esi, eax                        ; Start address
    mov ecx, ebx                        ; Length
    
    ; Clear pattern results
    mov edi, pattern_results
    mov edx, 256
    xor eax, eax
    rep stosd
    
    ; Count byte frequencies
.count_loop:
    cmp ecx, 0
    je .count_done
    
    lodsb
    mov edx, eax
    inc dword [pattern_results + rdx*4]
    
    dec ecx
    jmp .count_loop
    
.count_done:
    ; Analyze patterns
    call vm_analyze_byte_patterns
    
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    pop rbp
    ret

; Analyze byte patterns
; Input: None (uses pattern_results)
; Output: None
vm_analyze_byte_patterns:
    push rax
    push rbx
    push rcx
    push rdx
    
    ; Print header
    push dword MSG_PATTERN_HEADER
    call vm_print_string
    add rsp, 8
    
    ; Find most common byte
    mov eax, 0
    mov ebx, 0
    mov ecx, 256
    mov edx, pattern_results
    
.find_max:
    cmp [edx + ecx*4 - 4], ebx
    jle .next_byte_check
    mov ebx, [edx + ecx*4 - 4]
    mov eax, ecx
    
.next_byte_check:
    loop .find_max
    
    ; Print most common byte
    push rbx
    push rax
    push dword MSG_PATTERN_MOST_COMMON
    call vm_print_formatted
    add rsp, 24
    
    ; Check for specific patterns
    call vm_check_specific_patterns
    
    pop rdx
    pop rcx
    pop rbx
    pop rax
    ret

; Check for specific memory patterns
; Input: None
; Output: None
vm_check_specific_patterns:
    push rax
    push rbx
    push rcx
    push rdx
    
    ; Check for zero pattern
    mov eax, [pattern_results]
    cmp eax, 0
    je .check_ff
    
    push rax
    push dword MSG_PATTERN_ZERO
    call vm_print_formatted
    add rsp, 16
    
.check_ff:
    ; Check for 0xFF pattern
    mov eax, [pattern_results + 255*4]
    cmp eax, 0
    je .check_aa
    
    push rax
    push dword MSG_PATTERN_FF
    call vm_print_formatted
    add rsp, 16
    
.check_aa:
    ; Check for 0xAA pattern
    mov eax, [pattern_results + 170*4]
    cmp eax, 0
    je .check_55
    
    push rax
    push dword MSG_PATTERN_AA
    call vm_print_formatted
    add rsp, 16
    
.check_55:
    ; Check for 0x55 pattern
    mov eax, [pattern_results + 85*4]
    cmp eax, 0
    je .patterns_done
    
    push rax
    push dword MSG_PATTERN_55
    call vm_print_formatted
    add rsp, 16
    
.patterns_done:
    pop rdx
    pop rcx
    pop rbx
    pop rax
    ret

; Memory protection check
; Input: EAX = address, EBX = length
; Output: EAX = 0 if protected, 1 if accessible
vm_mem_check_protection:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    
    ; For now, assume all memory is accessible
    ; In a real implementation, would check VM memory protection
    
    mov eax, 1                          ; Accessible
    
    pop rcx
    pop rbx
    pop rbp
    ret

; String constants
MSG_MEM_DUMP_HEADER     db "Memory dump from 0x%x, length %d bytes", 10, 0
MSG_MEM_DUMP_ADDR_HDR   db "Address    00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F  |ASCII|", 10, 0
MSG_MEM_DUMP_ADDR       db "0x%08x ", 0
MSG_MEM_DUMP_BYTE       db "%02x ", 0
MSG_MEM_DUMP_CHAR       db "%c", 0
MSG_MEM_DUMP_DOT        db ".", 0
MSG_MEM_DUMP_FOOTER     db "Dump complete", 10, 0
MSG_MEM_ANALYSIS_HEADER db "=== Memory Analysis ===", 10, 0
MSG_MEM_TOTAL          db "Total memory: %d bytes", 10, 0
MSG_MEM_USED           db "Used memory: %d bytes", 10, 0
MSG_MEM_FREE           db "Free memory: %d bytes", 10, 0
MSG_MEM_FREE_BLOCKS    db "Free blocks: %d", 10, 0
MSG_MEM_ALLOC_BLOCKS   db "Allocated blocks: %d", 10, 0
MSG_MEM_LARGEST_FREE   db "Largest free block: %d bytes", 10, 0
MSG_MEM_ANALYSIS_FOOTER db "=======================", 10, 0
MSG_MEM_SEARCH_FOUND   db "Found %d matches", 10, 0
MSG_MEM_FILL_DONE      db "Filled %d bytes with pattern 0x%02x", 10, 0
MSG_MEM_COMPARE_RESULT db "Memory compare: %s", 10, 0
MSG_PATTERN_HEADER     db "=== Pattern Analysis ===", 10, 0
MSG_PATTERN_MOST_COMMON db "Most common byte: 0x%02x (%d occurrences)", 10, 0
MSG_PATTERN_ZERO       db "Zero pattern detected: %d zeros", 10, 0
MSG_PATTERN_FF         db "0xFF pattern detected: %d bytes", 10, 0
MSG_PATTERN_AA         db "0xAA pattern detected: %d bytes", 10, 0
MSG_PATTERN_55         db "0x55 pattern detected: %d bytes", 10, 0
MSG_NEWLINE            db 10, 0

%endif ; VM_MEMORY_TOOLS_ASM
