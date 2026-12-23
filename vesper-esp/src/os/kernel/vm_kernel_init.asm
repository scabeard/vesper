; Virtual ESP OS Kernel - Initialization Module
; Handles kernel initialization and setup

; Initialize the virtual OS kernel
; Input: None
; Output: None
vm_kernel_init:
    push rbp
    mov rbp, rsp
    
    ; Initialize kernel data
    mov qword [kernel_initialized], 1
    mov qword [current_task_id], 0
    mov qword [task_count], 0
    mov qword [system_ticks], 0
    
    ; Set up kernel stack
    mov rax, kernel_stack_end
    mov [kernel_stack_ptr], rax
    
    ; Create initial task (Task 0)
    call vm_create_task
    test rax, rax
    jz .init_failed
    
    mov qword [current_task_id], rax
    
    ; Log kernel initialization
    push rax
    mov rax, MSG_KERNEL_INIT
    push rax
    call vm_print_string
    add rsp, 8
    
    mov rax, 1                          ; Success
    jmp .init_done
    
.init_failed:
    mov rax, 0                          ; Failure
    
.init_done:
    pop rbp
    ret
