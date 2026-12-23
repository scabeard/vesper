; ============================================================================
; Virtual Memory Manager Module
; Manages 64KB virtual address space with heap/stack management
; Memory protection and access control for Virtual ESP VM
; ============================================================================

bits 64
section .text

; Include configuration
%include "config/isa_config.asm"
%include "config/vm_config.asm"

; External references
extern vm_memory
extern vm_state_data
extern vm_activate_evasion

; Memory management functions
global vm_init_memory
global vm_alloc_heap
global vm_free_heap
global vm_push_stack
global vm_pop_stack
global vm_stack_peek
global vm_get_memory_info

; Memory access permissions
%define MEM_READ    1
%define MEM_WRITE   2
%define MEM_EXECUTE 4
%define MEM_STACK   8
%define MEM_HEAP    16

; Memory region definitions
%define ROM_START   0x0000
%define ROM_END     0x0FFF
%define HEAP_START  0x1000
%define HEAP_END    0x7FFF
%define STACK_START 0x8000
%define STACK_END   0x83FF
%define RESERVED_START 0x8400
%define RESERVED_END 0xFFFF

; ============================================================================
; Initialize Virtual Memory System
; ============================================================================
vm_init_memory:
    push rbp
    mov rbp, rsp
    
    ; Clear all memory
    lea rdi, [vm_memory]
    mov rcx, VM_MEMORY_SIZE
    xor rax, rax
    rep stosb
    
    ; Initialize heap management
    mov rax, HEAP_START
    mov [vm_state_data + vm_state.registers + 8*8], rax  ; Use registers array for heap_start
    mov rax, HEAP_END
    mov [vm_state_data + vm_state.registers + 9*8], rax  ; Use registers array for heap_end
    mov rax, HEAP_START
    mov [vm_state_data + vm_state.registers + 10*8], rax ; Use registers array for heap_ptr
    mov qword [vm_state_data + vm_state.registers + 11*8], 0 ; Use registers array for heap_size
    
    ; Initialize stack
    mov rax, STACK_START
    mov [vm_state_data + vm_state.registers + 12*8], rax ; Use registers array for stack_start
    mov rax, STACK_END
    mov [vm_state_data + vm_state.registers + 13*8], rax ; Use registers array for stack_end
    mov rax, STACK_END
    mov [vm_state_data + vm_state.registers + 14*8], rax ; Use registers array for stack_ptr
    mov qword [vm_state_data + vm_state.registers + 15*8], 0 ; Use registers array for stack_size
    
    ; Set up memory protection table
    call vm_init_memory_protection
    
    pop rbp
    ret

; ============================================================================
; Memory Protection Initialization
; ============================================================================
vm_init_memory_protection:
    push rbp
    mov rbp, rsp
    
    ; Initialize memory protection flags
    ; ROM region - Read/Execute only
    mov rax, ROM_START
.init_rom_loop:
    cmp rax, ROM_END
    jg .init_heap_start
    
    mov rbx, vm_memory
    add rbx, rax
    mov byte [rbx + VM_MEMORY_SIZE], MEM_READ | MEM_EXECUTE
    
    inc rax
    jmp .init_rom_loop

.init_heap_start:
    ; Heap region - Read/Write only
    mov rax, HEAP_START
.init_heap_loop:
    cmp rax, HEAP_END
    jg .init_stack_start
    
    mov rbx, vm_memory
    add rbx, rax
    mov byte [rbx + VM_MEMORY_SIZE], MEM_READ | MEM_WRITE
    
    inc rax
    jmp .init_heap_loop

.init_stack_start:
    ; Stack region - Read/Write only
    mov rax, STACK_START
.init_stack_loop:
    cmp rax, STACK_END
    jg .init_reserved_start
    
    mov rbx, vm_memory
    add rbx, rax
    mov byte [rbx + VM_MEMORY_SIZE], MEM_READ | MEM_WRITE | MEM_STACK
    
    inc rax
    jmp .init_stack_loop

.init_reserved_start:
    ; Reserved region - No access
    mov rax, RESERVED_START
.init_reserved_loop:
    cmp rax, RESERVED_END
    jg .protection_init_done
    
    mov rbx, vm_memory
    add rbx, rax
    mov byte [rbx + VM_MEMORY_SIZE], 0
    
    inc rax
    jmp .init_reserved_loop

.protection_init_done:
    pop rbp
    ret

; ============================================================================
; Heap Memory Allocation
; ============================================================================
vm_alloc_heap:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    
    ; Input: RSI = size in bytes
    ; Output: RAX = virtual address or 0 on failure
    
    mov rbx, rsi              ; Store requested size
    
    ; Get current heap pointer
    mov rax, [vm_state_data + vm_state.registers + 10*8]
    mov rcx, [vm_state_data + vm_state.registers + 9*8]
    
    ; Check if there's enough space
    add rax, rbx
    cmp rax, rcx
    jg .heap_alloc_failed
    
    ; Update heap pointer
    mov rax, [vm_state_data + vm_state.registers + 10*8]
    mov rcx, rax
    add rcx, rbx
    mov [vm_state_data + vm_state.registers + 10*8], rcx
    
    ; Update heap size
    mov rcx, [vm_state_data + vm_state.registers + 11*8]
    add rcx, rbx
    mov [vm_state_data + vm_state.registers + 11*8], rcx
    
    ; Return allocated address
    mov rax, rax
    
    pop rcx
    pop rbx
    pop rbp
    ret

.heap_alloc_failed:
    xor rax, rax              ; Return 0 on failure
    
    pop rcx
    pop rbx
    pop rbp
    ret

; ============================================================================
; Heap Memory Deallocation (Simple - Mark as free)
; ============================================================================
vm_free_heap:
    ; For simplicity, we'll implement a basic free that resets heap
    ; In a real implementation, you'd use a more sophisticated allocator
    
    push rbp
    mov rbp, rsp
    
    ; Reset heap to start position
    mov rax, HEAP_START
    mov [vm_state_data + vm_state.registers + 10*8], rax
    mov qword [vm_state_data + vm_state.registers + 11*8], 0
    
    pop rbp
    ret

; ============================================================================
; Stack Operations
; ============================================================================

; Push value onto stack
vm_push_stack:
    push rbp
    mov rbp, rsp
    
    ; Input: RSI = value to push
    
    ; Check stack bounds (stack grows downward from STACK_END)
    mov rax, [vm_state_data + vm_state.registers + 14*8]
    mov rcx, [vm_state_data + vm_state.registers + 12*8]
    cmp rax, rcx
    jle .stack_overflow
    
    ; Decrement stack pointer
    sub rax, 8
    mov [vm_state_data + vm_state.registers + 14*8], rax
    
    ; Store value
    mov rbx, vm_memory
    add rbx, rax
    mov qword [rbx], rsi
    
    ; Update stack size
    mov rcx, [vm_state_data + vm_state.registers + 15*8]
    inc rcx
    mov [vm_state_data + vm_state.registers + 15*8], rcx
    
    pop rbp
    ret

.stack_overflow:
    ; Stack overflow - trigger evasion
    call vm_activate_evasion
    pop rbp
    ret

; Pop value from stack
vm_pop_stack:
    push rbp
    mov rbp, rsp
    
    ; Output: RAX = popped value
    
    ; Check stack bounds (stack pointer should not exceed STACK_END)
    mov rax, [vm_state_data + vm_state.registers + 14*8]
    mov rcx, [vm_state_data + vm_state.registers + 13*8]
    cmp rax, rcx
    jge .stack_underflow
    
    ; Load value
    mov rbx, vm_memory
    add rbx, rax
    mov rsi, qword [rbx]
    
    ; Increment stack pointer
    add rax, 8
    mov [vm_state_data + vm_state.registers + 14*8], rax
    
    ; Update stack size
    mov rcx, [vm_state_data + vm_state.registers + 15*8]
    dec rcx
    mov [vm_state_data + vm_state.registers + 15*8], rcx
    
    ; Return value
    mov rax, rsi
    
    pop rbp
    ret

.stack_underflow:
    ; Stack underflow - trigger evasion
    xor rax, rax
    call vm_activate_evasion
    pop rbp
    ret

; Peek at top of stack without popping
vm_stack_peek:
    push rbp
    mov rbp, rsp
    
    ; Output: RAX = value at top of stack
    
    ; Check stack bounds
    mov rax, [vm_state_data + vm_state.registers + 14*8]
    mov rcx, [vm_state_data + vm_state.registers + 13*8]
    cmp rax, rcx
    jge .stack_empty
    
    ; Load value without modifying stack pointer
    mov rbx, vm_memory
    add rbx, rax
    mov rax, qword [rbx]
    
    pop rbp
    ret

.stack_empty:
    ; Stack empty - return 0
    xor rax, rax
    pop rbp
    ret

; ============================================================================
; Memory Access Validation
; ============================================================================
vm_check_memory_access:
    push rbp
    mov rbp, rsp
    
    ; Input: RDI = virtual address, RSI = permissions
    ; Output: RAX = 1 if allowed, 0 if denied
    
    mov rax, rdi              ; Address
    mov rcx, rsi              ; Requested permissions
    
    ; Check address bounds
    cmp rax, VM_MEMORY_SIZE
    jge .access_denied
    
    ; Get memory protection flags
    mov rbx, vm_memory
    add rbx, rax
    mov dl, byte [rbx + VM_MEMORY_SIZE]
    
    ; Check if requested permissions are allowed
    test dl, cl
    jz .access_denied
    
    ; Additional checks based on memory region
    cmp rax, ROM_START
    jge .check_heap
    
    cmp rax, ROM_END
    jle .check_write_permission
    
.check_heap:
    cmp rax, HEAP_START
    jge .check_stack
    
    cmp rax, HEAP_END
    jle .check_write_permission
    
.check_stack:
    cmp rax, STACK_START
    jge .check_reserved
    
    cmp rax, STACK_END
    jle .check_stack_permission
    
.check_reserved:
    ; Reserved region - always deny
    xor rax, rax
    jmp .access_check_done
    
.check_write_permission:
    ; ROM region - deny write attempts
    test cl, MEM_WRITE
    jnz .access_denied
    
    mov rax, 1
    jmp .access_check_done
    
.check_stack_permission:
    ; Stack region - allow read/write
    test cl, MEM_READ | MEM_WRITE
    jz .access_denied
    
    mov rax, 1
    jmp .access_check_done
    
.access_denied:
    xor rax, rax
    call vm_activate_evasion
    
.access_check_done:
    pop rbp
    ret

; ============================================================================
; Memory Information
; ============================================================================
vm_get_memory_info:
    push rbp
    mov rbp, rsp
    
    ; Output memory statistics
    ; RAX = heap used, RBX = stack used, RCX = total free
    
    mov rax, [vm_state_data + vm_state.registers + 11*8]
    mov rbx, [vm_state_data + vm_state.registers + 15*8]
    
    ; Calculate free memory
    mov rcx, VM_MEMORY_SIZE
    sub rcx, ROM_END
    sub rcx, rax              ; Subtract heap used
    sub rcx, rbx              ; Subtract stack used
    
    pop rbp
    ret

; ============================================================================
; External function for dispatcher
; ============================================================================
global vm_activate_evasion

; External evasion function
extern vm_activate_evasion

; ============================================================================
; Memory Management Helper Functions
; ============================================================================

; Clear a memory region
vm_clear_memory:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx
    
    ; Input: RDI = start address, RSI = size
    mov rbx, vm_memory
    add rbx, rdi              ; Calculate actual memory address
    mov rcx, rsi              ; Size
    xor rax, rax              ; Clear value
    
    ; Clear memory
    rep stosb
    
    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret

; Copy memory region
vm_copy_memory:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx
    
    ; Input: RDI = dest, RSI = src, RDX = size
    mov rbx, vm_memory
    add rdi, rbx              ; Destination address
    add rsi, rbx              ; Source address
    mov rcx, rdx              ; Size
    
    ; Copy memory
    rep movsb
    
    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret

; Fill memory region
vm_fill_memory:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx
    
    ; Input: RDI = address, RSI = size, RDX = value
    mov rbx, vm_memory
    add rbx, rdi              ; Calculate actual memory address
    mov rcx, rsi              ; Size
    mov rax, rdx              ; Fill value
    
    ; Fill memory (8 bytes at a time)
    shr rcx, 3
    rep stosq
    
    ; Handle remaining bytes
    mov rcx, rsi
    and rcx, 7
    rep stosb
    
    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret

; ============================================================================
; Data Section
; ============================================================================

section .data
    ; Memory management constants
    memory_error_msg: db "Memory access violation", 0
    stack_overflow_msg: db "Stack overflow detected", 0
    heap_overflow_msg: db "Heap overflow detected", 0

; ============================================================================
; External references
; ============================================================================

; VM state data (from vm_state module)
extern vm_state_data
extern vm_memory
