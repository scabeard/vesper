; Virtual ESP Memory Search Module
; Provides memory search, fill, compare, and pattern detection
; for the Virtual ESP Malware Lab

%ifndef VM_MEMORY_SEARCH_ASM
%define VM_MEMORY_SEARCH_ASM

section .data

; Pattern detection results
pattern_results:
    times 256 dq 0                    ; Count of each byte value

section .text

; External function declarations
extern vm_print_formatted
extern vm_print_string

; Search memory for pattern
; Input: EAX = pattern, RBX = start address, RCX = length
; Output: RAX = number of matches found
global vm_mem_search
vm_mem_search:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    
    mov rsi, rbx                        ; Start address
    mov rdx, rcx                        ; Length
    mov dil, al                         ; Pattern byte
    xor rax, rax                        ; Match count
    
.search_loop:
    cmp rdx, 0
    je .search_done
    
    cmp byte [rsi], dil                 ; Compare with pattern
    jne .next_byte
    
    inc rax                             ; Found match
    
.next_byte:
    inc rsi
    dec rdx
    jmp .search_loop
    
.search_done:
    ; Print results
    push rax
    push qword MSG_MEM_SEARCH_FOUND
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
; Input: RAX = start address, RBX = length, CL = pattern
; Output: None
global vm_mem_fill
vm_mem_fill:
    push rbp
    mov rbp, rsp
    push rax
    push rbx
    push rcx
    push rdx
    push rdi
    
    mov rdi, rax                        ; Start address
    mov rdx, rbx                        ; Length
    mov al, cl                          ; Pattern byte
    
    ; Fill memory
    mov rcx, rdx
    rep stosb
    
    ; Print results
    push rbx
    push rax
    push qword MSG_MEM_FILL_DONE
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
; Input: RAX = address1, RBX = address2, RCX = length
; Output: RAX = 0 if equal, 1 if different
global vm_mem_compare
vm_mem_compare:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    
    mov rsi, rax                        ; First address
    mov rdi, rbx                        ; Second address
    
    ; Compare memory using repe cmpsb
    repe cmpsb
    
    ; Check result
    jz .memory_equal
    
    mov rax, 1                          ; Different
    jmp .compare_done
    
.memory_equal:
    mov rax, 0                          ; Equal
    
.compare_done:
    ; Print results
    push rax
    push qword MSG_MEM_COMPARE_RESULT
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
; Input: RAX = start address, RBX = length
; Output: None (updates pattern_results)
global vm_mem_detect_patterns
vm_mem_detect_patterns:
    push rbp
    mov rbp, rsp
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    
    mov rsi, rax                        ; Start address
    mov rdx, rbx                        ; Length (use RDX instead of RCX)
    
    ; Clear pattern results
    mov rdi, pattern_results
    mov rcx, 256
    xor rax, rax
    rep stosq
    
    ; Count byte frequencies
.count_loop:
    cmp rdx, 0                          ; Check length in RDX
    je .count_done
    
    lodsb
    movzx rcx, al                       ; Zero-extend byte to 64-bit
    inc qword [pattern_results + rcx*8]
    
    dec rdx                             ; Decrement length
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
    push qword MSG_PATTERN_HEADER
    call vm_print_string
    add rsp, 8
    
    ; Find most common byte
    xor rax, rax
    xor rbx, rbx
    mov rcx, 256
    mov rdx, pattern_results
    
.find_max:
    cmp [rdx + rcx*8 - 8], rbx
    jle .next_byte_check
    mov rbx, [rdx + rcx*8 - 8]
    mov rax, rcx
    
.next_byte_check:
    loop .find_max
    
    ; Print most common byte
    push rbx
    push rax
    push qword MSG_PATTERN_MOST_COMMON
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
    mov rax, [pattern_results]
    cmp rax, 0
    je .check_ff
    
    push rax
    push qword MSG_PATTERN_ZERO
    call vm_print_formatted
    add rsp, 16
    
.check_ff:
    ; Check for 0xFF pattern
    mov rax, [pattern_results + 255*8]
    cmp rax, 0
    je .check_aa
    
    push rax
    push qword MSG_PATTERN_FF
    call vm_print_formatted
    add rsp, 16
    
.check_aa:
    ; Check for 0xAA pattern
    mov rax, [pattern_results + 170*8]
    cmp rax, 0
    je .check_55
    
    push rax
    push qword MSG_PATTERN_AA
    call vm_print_formatted
    add rsp, 16
    
.check_55:
    ; Check for 0x55 pattern
    mov rax, [pattern_results + 85*8]
    cmp rax, 0
    je .patterns_done
    
    push rax
    push qword MSG_PATTERN_55
    call vm_print_formatted
    add rsp, 16
    
.patterns_done:
    pop rdx
    pop rcx
    pop rbx
    pop rax
    ret

; Memory protection check
; Input: RAX = address, RBX = length
; Output: RAX = 0 if protected, 1 if accessible
global vm_mem_check_protection
vm_mem_check_protection:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    
    ; For now, assume all memory is accessible
    ; In a real implementation, would check VM memory protection
    
    mov rax, 1                          ; Accessible
    
    pop rcx
    pop rbx
    pop rbp
    ret

; String constants
MSG_MEM_SEARCH_FOUND   db "Found %d matches", 10, 0
MSG_MEM_FILL_DONE      db "Filled %d bytes with pattern 0x%02x", 10, 0
MSG_MEM_COMPARE_RESULT db "Memory compare: %s", 10, 0
MSG_PATTERN_HEADER     db "=== Pattern Analysis ===", 10, 0
MSG_PATTERN_MOST_COMMON db "Most common byte: 0x%02x (%d occurrences)", 10, 0
MSG_PATTERN_ZERO       db "Zero pattern detected: %d zeros", 10, 0
MSG_PATTERN_FF         db "0xFF pattern detected: %d bytes", 10, 0
MSG_PATTERN_AA         db "0xAA pattern detected: %d bytes", 10, 0
MSG_PATTERN_55         db "0x55 pattern detected: %d bytes", 10, 0

%endif ; VM_MEMORY_SEARCH_ASM
