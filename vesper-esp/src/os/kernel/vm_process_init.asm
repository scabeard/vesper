; Virtual ESP Process Management - Initialization Module
; Handles process management subsystem initialization and system process creation

%ifndef VM_PROCESS_INIT_ASM
%define VM_PROCESS_INIT_ASM

; Include kernel definitions
%include "vm_kernel.asm"

; Initialize process management subsystem
; Input: None
; Output: None
vm_process_init:
    push rbp
    mov rbp, rsp
    push rax
    push rbx
    push rcx
    
    ; Initialize process array
    xor rax, rax
    mov rcx, MAX_TASKS
    mov rdi, process_array
    rep stosq
    
    ; Create system processes
    call vm_create_system_processes
    
    mov rax, 1                          ; Success
    
.cleanup:
    pop rcx
    pop rbx
    pop rax
    pop rbp
    ret

; Create system processes (idle, init, etc.)
; Input: None
; Output: None
vm_create_system_processes:
    push rbp
    mov rbp, rsp
    push rax
    push rbx
    push rcx
    push rdx
    
    ; Create idle process (Task 0)
    mov rbx, default_process_names
    mov rcx, PROCESS_FLAG_SYSTEM | PROCESS_FLAG_CRITICAL
    call vm_create_process
    test rax, rax
    jz .idle_failed
    
    mov [current_task_id], rax
    
.idle_failed:
    ; Create init process (Task 1)
    mov rbx, default_process_names + 8
    mov rcx, PROCESS_FLAG_SYSTEM
    call vm_create_process
    test rax, rax
    jz .init_failed
    
.init_failed:
    ; Create shell process (Task 2)
    mov rbx, default_process_names + 16
    mov rcx, PROCESS_FLAG_USER
    call vm_create_process
    
.cleanup:
    pop rdx
    pop rcx
    pop rbx
    pop rax
    pop rbp
    ret

%endif ; VM_PROCESS_INIT_ASM
