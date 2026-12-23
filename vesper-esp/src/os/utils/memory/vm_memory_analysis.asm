; Virtual ESP Memory Analysis Module
; Provides memory usage analysis and statistics
; for the Virtual ESP Malware Lab

%ifndef VM_MEMORY_ANALYSIS_ASM
%define VM_MEMORY_ANALYSIS_ASM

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

section .text

; External function declarations
extern vm_get_memory_stats
extern vm_print_string
extern vm_print_formatted

; Initialize memory analysis
; Input: None
; Output: None
global vm_memory_analysis_init
vm_memory_analysis_init:
    push rbp
    mov rbp, rsp
    
    ; Initialize analysis data
    mov qword [mem_analysis], 0
    mov qword [mem_analysis + 8], 0
    mov qword [mem_analysis + 16], 0
    mov qword [mem_analysis + 24], 0
    mov qword [mem_analysis + 32], 0
    mov qword [mem_analysis + 40], 0
    mov qword [mem_analysis + 48], 0
    
    mov rax, 1                          ; Success
    
    pop rbp
    ret

; Analyze memory usage
; Input: None
; Output: None (updates mem_analysis)
global vm_mem_analyze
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
    mov [mem_analysis + 16], rbx        ; Used memory
    mov [mem_analysis + 32], rcx        ; Free memory
    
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
    mov rax, [mem_analysis]             ; Total memory
    mov rbx, [mem_analysis + 16]        ; Used memory
    mov rcx, [mem_analysis + 32]        ; Free memory
    
    ; Estimate block counts (simplified)
    mov qword [mem_analysis + 24], 1    ; Free blocks (estimate)
    mov qword [mem_analysis + 32], 1    ; Allocated blocks (estimate)
    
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
    mov rax, [mem_analysis + 32]        ; Free memory
    mov [mem_analysis + 40], rax        ; Largest free block
    mov [mem_analysis + 48], rax        ; Smallest free block (simplified)
    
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
    push qword MSG_MEM_ANALYSIS_HEADER
    call vm_print_string
    add rsp, 8
    
    ; Print total memory
    mov rax, [mem_analysis]
    push rax
    push qword MSG_MEM_TOTAL
    call vm_print_formatted
    add rsp, 16
    
    ; Print used memory
    mov rax, [mem_analysis + 16]
    push rax
    push qword MSG_MEM_USED
    call vm_print_formatted
    add rsp, 16
    
    ; Print free memory
    mov rax, [mem_analysis + 32]
    push rax
    push qword MSG_MEM_FREE
    call vm_print_formatted
    add rsp, 16
    
    ; Print block counts
    mov rax, [mem_analysis + 24]
    push rax
    push qword MSG_MEM_FREE_BLOCKS
    call vm_print_formatted
    add rsp, 16
    
    mov rax, [mem_analysis + 32]
    push rax
    push qword MSG_MEM_ALLOC_BLOCKS
    call vm_print_formatted
    add rsp, 16
    
    ; Print largest free block
    mov rax, [mem_analysis + 40]
    push rax
    push qword MSG_MEM_LARGEST_FREE
    call vm_print_formatted
    add rsp, 16
    
    ; Print footer
    push qword MSG_MEM_ANALYSIS_FOOTER
    call vm_print_string
    add rsp, 8
    
    pop rdx
    pop rcx
    pop rbx
    pop rax
    ret

; String constants
MSG_MEM_ANALYSIS_HEADER db "=== Memory Analysis ===", 10, 0
MSG_MEM_TOTAL          db "Total memory: %d bytes", 10, 0
MSG_MEM_USED           db "Used memory: %d bytes", 10, 0
MSG_MEM_FREE           db "Free memory: %d bytes", 10, 0
MSG_MEM_FREE_BLOCKS    db "Free blocks: %d", 10, 0
MSG_MEM_ALLOC_BLOCKS   db "Allocated blocks: %d", 10, 0
MSG_MEM_LARGEST_FREE   db "Largest free block: %d bytes", 10, 0
MSG_MEM_ANALYSIS_FOOTER db "=======================", 10, 0

%endif ; VM_MEMORY_ANALYSIS_ASM
