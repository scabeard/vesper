; Virtual ESP Memory Tools Main Interface
; Provides unified interface to all memory tools modules
; for the Virtual ESP Malware Lab

%ifndef VM_MEMORY_TOOLS_MAIN_ASM
%define VM_MEMORY_TOOLS_MAIN_ASM

section .text

; External function declarations (from separate memory modules)
extern vm_memory_analysis_init
extern vm_mem_dump
extern vm_mem_analyze
extern vm_mem_search
extern vm_mem_fill
extern vm_mem_compare
extern vm_mem_detect_patterns
extern vm_mem_check_protection

; Initialize all memory tools
; Input: None
; Output: None
vm_memory_tools_init:
    push rbp
    mov rbp, rsp
    
    ; Initialize each module
    call vm_memory_analysis_init
    
    mov rax, 1                          ; Success
    
    pop rbp
    ret

; Unified memory dump function
; Input: RAX = start address, RBX = length
; Output: None
vm_memory_dump:
    push rbp
    mov rbp, rsp
    call vm_mem_dump
    pop rbp
    ret

; Unified memory analysis function
; Input: None
; Output: None
vm_memory_analyze:
    push rbp
    mov rbp, rsp
    call vm_mem_analyze
    pop rbp
    ret

; Unified memory search function
; Input: EAX = pattern, RBX = start address, RCX = length
; Output: RAX = number of matches
vm_memory_search:
    push rbp
    mov rbp, rsp
    call vm_mem_search
    pop rbp
    ret

; Unified memory fill function
; Input: RAX = start address, RBX = length, CL = pattern
; Output: None
vm_memory_fill:
    push rbp
    mov rbp, rsp
    call vm_mem_fill
    pop rbp
    ret

; Unified memory compare function
; Input: RAX = address1, RBX = address2, RCX = length
; Output: RAX = 0 if equal, 1 if different
vm_memory_compare:
    push rbp
    mov rbp, rsp
    call vm_mem_compare
    pop rbp
    ret

; Unified pattern detection function
; Input: RAX = start address, RBX = length
; Output: None
vm_memory_detect_patterns:
    push rbp
    mov rbp, rsp
    call vm_mem_detect_patterns
    pop rbp
    ret

; Memory protection check
; Input: RAX = address, RBX = length
; Output: RAX = 0 if protected, 1 if accessible
vm_memory_check_protection:
    push rbp
    mov rbp, rsp
    call vm_mem_check_protection
    pop rbp
    ret

%endif ; VM_MEMORY_TOOLS_MAIN_ASM
