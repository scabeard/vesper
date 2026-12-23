; Virtual ESP Interrupt System
; Handles virtual interrupts, timers, and I/O events
; for the Virtual ESP Malware Lab

%ifndef VM_INTERRUPTS_ASM
%define VM_INTERRUPTS_ASM

; Include kernel definitions
%include "vm_kernel.asm"

; Interrupt constants
MAX_INTERRUPTS      equ 256           ; Maximum interrupt vectors
IRQ_BASE            equ 32            ; Hardware interrupt base
TIMER_IRQ           equ IRQ_BASE + 0  ; Timer interrupt
KEYBOARD_IRQ        equ IRQ_BASE + 1  ; Keyboard interrupt
DISK_IRQ            equ IRQ_BASE + 2  ; Disk interrupt
NETWORK_IRQ         equ IRQ_BASE + 3  ; Network interrupt
SYSCALL_IRQ         equ 0x80          ; System call interrupt

; Interrupt types
INT_TYPE_HW         equ 0x01          ; Hardware interrupt
INT_TYPE_SW         equ 0x02          ; Software interrupt
INT_TYPE_EXCEPTION  equ 0x04          ; CPU exception

; Interrupt descriptor
struc interrupt_descriptor
.handler:          resq 1            ; Handler function pointer (64-bit)
.flags:            resq 1            ; Interrupt flags (64-bit)
.privilege:        resq 1            ; Required privilege level (64-bit)
.endstruc

; Interrupt context save area
struc interrupt_context
.rax:              resq 1            ; Saved RAX
.rbx:              resq 1            ; Saved RBX
.rcx:              resq 1            ; Saved RCX
.rdx:              resq 1            ; Saved RDX
.rsi:              resq 1            ; Saved RSI
.rdi:              resq 1            ; Saved RDI
.rbp:              resq 1            ; Saved RBP
.pc:               resq 1            ; Saved program counter
.sp:               resq 1            ; Saved stack pointer
.flags:            resq 1            ; Saved flags
.int_num:          resq 1            ; Interrupt number
.endstruc

; Calculate interrupt context size
interrupt_context_size equ $ - interrupt_context

; Interrupt management data
section .data

; Interrupt vector table
interrupt_table:
    times MAX_INTERRUPTS dq 0         ; Array of interrupt descriptors (64-bit)

; Interrupt statistics
interrupt_count:
    times MAX_INTERRUPTS dq 0         ; Count of each interrupt type (64-bit)

; Timer variables
timer_frequency     dq 100            ; Timer ticks per second (64-bit)
timer_counter       dq 0              ; Current timer count (64-bit)

section .bss

; Current interrupt context (uninitialized data)
current_context:
    resb 128                          ; Current interrupt context (128 bytes)

section .text

; Initialize interrupt system
; Input: None
; Output: None
vm_interrupt_init:
    push rbp
    mov rbp, rsp
    push rax
    push rbx
    push rcx
    
    ; Clear interrupt table
    xor rax, rax
    mov rcx, MAX_INTERRUPTS
    mov rdi, interrupt_table
    rep stosq
    
    ; Register default handlers
    call vm_register_default_handlers
    
    ; Initialize timer
    mov qword [timer_frequency], 100
    mov qword [timer_counter], 0
    
    ; Enable interrupts
    mov rax, 1
    call vm_interrupt_enable
    
    mov rax, 1                          ; Success
    
.cleanup:
    pop rcx
    pop rbx
    pop rax
    pop rbp
    ret

; Register default interrupt handlers
; Input: None
; Output: None
vm_register_default_handlers:
    push rax
    push rbx
    push rcx
    
    ; Register timer interrupt handler
    mov rax, TIMER_IRQ
    mov rbx, vm_timer_handler
    mov rcx, INT_TYPE_HW
    call vm_register_interrupt
    
    ; Register keyboard interrupt handler
    mov rax, KEYBOARD_IRQ
    mov rbx, vm_keyboard_handler
    mov rcx, INT_TYPE_HW
    call vm_register_interrupt
    
    ; Register disk interrupt handler
    mov rax, DISK_IRQ
    mov rbx, vm_disk_handler
    mov rcx, INT_TYPE_HW
    call vm_register_interrupt
    
    ; Register network interrupt handler
    mov rax, NETWORK_IRQ
    mov rbx, vm_network_handler
    mov rcx, INT_TYPE_HW
    call vm_register_interrupt
    
    ; Register system call interrupt handler
    mov rax, SYSCALL_IRQ
    mov rbx, vm_syscall_handler_stub
    mov rcx, INT_TYPE_SW
    call vm_register_interrupt
    
    ; Register exception handlers
    mov rax, 0                        ; Division by zero
    mov rbx, vm_exception_handler
    mov rcx, INT_TYPE_EXCEPTION
    call vm_register_interrupt
    
    mov rax, 1                        ; Debug exception
    mov rbx, vm_exception_handler
    mov rcx, INT_TYPE_EXCEPTION
    call vm_register_interrupt
    
    mov rax, 3                        ; Breakpoint
    mov rbx, vm_exception_handler
    mov rcx, INT_TYPE_EXCEPTION
    call vm_register_interrupt
    
    mov rax, 6                        ; Invalid opcode
    mov rbx, vm_exception_handler
    mov rcx, INT_TYPE_EXCEPTION
    call vm_register_interrupt
    
.cleanup:
    pop rcx
    pop rbx
    pop rax
    ret

; Register an interrupt handler
; Input: RAX = interrupt number, RBX = handler, RCX = flags
; Output: None
vm_register_interrupt:
    push rbp
    mov rbp, rsp
    push rax
    push rbx
    push rcx
    push rdx
    
    ; Validate interrupt number
    cmp rax, MAX_INTERRUPTS
    jae .invalid_interrupt
    
    ; Allocate interrupt descriptor
    mov rdx, interrupt_descriptor_size
    call vm_heap_alloc
    test rax, rax
    jz .alloc_failed
    
    mov rbx, rax                        ; Descriptor pointer
    
    ; Set handler
    mov [rbx + interrupt_descriptor.handler], rbx
    
    ; Set flags
    mov [rbx + interrupt_descriptor.flags], rcx
    
    ; Set default privilege (user level)
    mov qword [rbx + interrupt_descriptor.privilege], 3
    
    ; Install in interrupt table
    mov [interrupt_table + rax*8], rbx
    
    ; Log registration
    push rax
    push qword MSG_INTERRUPT_REGISTERED
    call vm_print_string
    add rsp, 8
    
.alloc_failed:
.invalid_interrupt:
    pop rdx
    pop rcx
    pop rbx
    pop rax
    pop rbp
    ret

; Handle interrupt dispatch
; Input: RAX = interrupt number, other registers saved by caller
; Output: None (restores registers and returns)
vm_handle_interrupt:
    push rbp
    mov rbp, rsp
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    
    ; Save interrupt number
    mov [current_context + interrupt_context.int_num], rax
    
    ; Get interrupt descriptor
    cmp rax, MAX_INTERRUPTS
    jae .invalid_interrupt
    
    mov rbx, [interrupt_table + rax*8]
    test rbx, rbx
    jz .no_handler
    
    ; Save current context
    mov [current_context + interrupt_context.rax], rax
    mov [current_context + interrupt_context.rbx], rbx
    mov [current_context + interrupt_context.rcx], rcx
    mov [current_context + interrupt_context.rdx], rdx
    mov [current_context + interrupt_context.rsi], rsi
    mov [current_context + interrupt_context.rdi], rdi
    mov [current_context + interrupt_context.rbp], rbp
    mov rax, [rbp + 40]                ; Load return address into RAX
    mov [current_context + interrupt_context.pc], rax  ; Store in context
    mov [current_context + interrupt_context.sp], rsp
    pushfq
    pop rax
    mov [current_context + interrupt_context.flags], rax
    
    ; Call handler
    mov rax, [rbx + interrupt_descriptor.handler]
    test rax, rax
    jz .no_handler
    
    call rax
    
    ; Restore context
    mov rax, [current_context + interrupt_context.rax]
    mov rbx, [current_context + interrupt_context.rbx]
    mov rcx, [current_context + interrupt_context.rcx]
    mov rdx, [current_context + interrupt_context.rdx]
    mov rsi, [current_context + interrupt_context.rsi]
    mov rdi, [current_context + interrupt_context.rdi]
    mov rbp, [current_context + interrupt_context.rbp]
    
    ; Increment interrupt counter
    mov rax, [current_context + interrupt_context.int_num]
    inc qword [interrupt_count + rax*8]
    
.no_handler:
.invalid_interrupt:
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    pop rbp
    iretq                             ; Return from interrupt (64-bit)

; Timer interrupt handler
; Input: None (called via interrupt)
; Output: None
vm_timer_handler:
    push rax
    push rbx
    push rcx
    
    ; Update system ticks
    call vm_update_ticks
    
    ; Check for task scheduling
    inc qword [timer_counter]
    mov rax, [timer_frequency]
    cmp qword [timer_counter], rax
    jl .timer_done
    
    mov qword [timer_counter], 0
    
    ; Time to schedule (round-robin)
    call vm_schedule
    
.timer_done:
    pop rcx
    pop rbx
    pop rax
    iretq

; Keyboard interrupt handler
; Input: None (called via interrupt)
; Output: None
vm_keyboard_handler:
    push rax
    push rbx
    push rcx
    
    ; Read keyboard data (simulated)
    ; In real implementation, would read from I/O port
    
    ; For now, just acknowledge
    mov rax, 1
    
    pop rcx
    pop rbx
    pop rax
    iretq

; Disk interrupt handler
; Input: None (called via interrupt)
; Output: None
vm_disk_handler:
    push rax
    push rbx
    push rcx
    
    ; Handle disk I/O completion
    ; Check disk status and complete pending operations
    
    ; For now, just acknowledge
    mov rax, 1
    
    pop rcx
    pop rbx
    pop rax
    iretq

; Network interrupt handler
; Input: None (called via interrupt)
; Output: None
vm_network_handler:
    push rax
    push rbx
    push rcx
    
    ; Handle network I/O completion
    ; Check network status and complete pending operations
    
    ; For now, just acknowledge
    mov rax, 1
    
    pop rcx
    pop rbx
    pop rax
    iretq

; System call handler stub
; Input: None (called via interrupt)
; Output: None
vm_syscall_handler_stub:
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    
    ; Get system call number from RAX
    mov rbx, rax
    
    ; Validate system call number (15 is SYS_NET_CLOSE)
    cmp rbx, 15
    jg .invalid_syscall
    
    ; Call system call handler
    push rbx                          ; Save syscall number
    call vm_syscall
    pop rbx                           ; Restore syscall number
    
    ; Log system call
    push rbx
    push qword MSG_SYSCALL_HANDLED
    call vm_print_string
    add rsp, 8
    
.invalid_syscall:
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    iretq

; Exception handler
; Input: None (called via interrupt)
; Output: None
vm_exception_handler:
    push rax
    push rbx
    push rcx
    push rdx
    
    ; Get exception number
    mov rax, [current_context + interrupt_context.int_num]
    
    ; Log exception
    push rax
    push qword MSG_EXCEPTION_OCCURRED
    call vm_print_string
    add rsp, 8
    
    ; For now, terminate current task
    ; TODO: Implement task termination
    
    ; Schedule next task
    call vm_schedule
    
    pop rdx
    pop rcx
    pop rbx
    pop rax
    iretq

; Raise software interrupt
; Input: RAX = interrupt number
; Output: None
vm_raise_interrupt:
    pushfq
    push rax
    int 0x80                          ; Use system call interrupt for software interrupts
    pop rax
    popfq
    ret

; Enable interrupts
; Input: RAX = 1 to enable, 0 to disable
; Output: None
vm_interrupt_enable:
    test rax, rax
    jz .disable
    
    sti                               ; Enable interrupts
    ret
    
.disable:
    cli                               ; Disable interrupts
    ret

; Get interrupt statistics
; Input: RAX = interrupt number
; Output: RAX = interrupt count
vm_get_interrupt_stats:
    cmp rax, MAX_INTERRUPTS
    jae .invalid
    
    mov rax, [interrupt_count + rax*8]
    ret
    
.invalid:
    xor rax, rax
    ret

; String constants
MSG_INTERRUPT_REGISTERED db "Interrupt %d registered", 10, 0
MSG_SYSCALL_HANDLED    db "System call %d handled", 10, 0
MSG_EXCEPTION_OCCURRED db "Exception %d occurred", 10, 0

; Calculate sizes
interrupt_descriptor_size equ $ - vm_register_interrupt

%endif ; VM_INTERRUPTS_ASM
