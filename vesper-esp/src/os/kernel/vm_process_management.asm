; Virtual ESP Process Management - Management Module
; Handles process suspension, resumption, and information display

%ifndef VM_PROCESS_MANAGEMENT_ASM
%define VM_PROCESS_MANAGEMENT_ASM

; Include process data definitions (includes kernel)
%include "vm_process_data.asm"

; Print detailed process information
; Input: RAX = Task ID
; Output: None
vm_print_process_info:
    push rbp
    mov rbp, rsp
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    
    ; Get process info
    mov rbx, [process_array + rax*8]
    test rbx, rbx
    jz .done
    
    ; Print task ID
    mov rax, [rbx + process_control_block.pcb + task_control_block.tid]
    push rax
    mov rax, MSG_PROCESS_ID
    push rax
    call vm_print_string
    add rsp, 16
    
    ; Print process name
    mov rsi, rbx
    add rsi, process_control_block.name
    mov rax, MSG_PROCESS_NAME
    push rax
    call vm_print_string
    add rsp, 8
    mov rax, rsi
    push rax
    call vm_print_string
    add rsp, 8
    
    ; Print state
    mov rcx, [rbx + task_control_block.state]
    mov rax, MSG_PROCESS_STATE
    push rax
    call vm_print_string
    add rsp, 8
    
    ; Print flags
    mov rcx, [rbx + process_control_block.flags]
    mov rax, MSG_PROCESS_FLAGS
    push rax
    call vm_print_string
    add rsp, 8
    
    ; Print parent
    mov rcx, [rbx + process_control_block.parent_tid]
    mov rax, MSG_PROCESS_PARENT
    push rax
    call vm_print_string
    add rsp, 8
    
    ; Print creation time
    mov rcx, [rbx + process_control_block.create_time]
    mov rax, MSG_PROCESS_CREATED
    push rax
    call vm_print_string
    add rsp, 8
    
    ; Print child count
    mov rcx, [rbx + process_control_block.child_count]
    mov rax, MSG_PROCESS_CHILDREN
    push rax
    call vm_print_string
    add rsp, 8
    
    ; Print separator
    mov rax, MSG_PROCESS_SEPARATOR
    push rax
    call vm_print_string
    add rsp, 8
    
.done:
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    pop rbp
    ret

; Suspend a process
; Input: RAX = Task ID
; Output: None
vm_suspend_process:
    push rbx
    
    mov rbx, [process_array + rax*8]
    test rbx, rbx
    jz .done
    
    ; Set suspended flag
    or qword [rbx + process_control_block.flags], PROCESS_FLAG_SUSPENDED
    
    ; Change task state to waiting
    mov rax, [rbx + process_control_block.pcb + task_control_block.tid]
    mov rbx, [task_array + rax*8]
    mov qword [rbx + task_control_block.state], TASK_STATE_WAITING
    
.done:
    pop rbx
    ret

; Resume a suspended process
; Input: RAX = Task ID
; Output: None
vm_resume_process:
    push rbx
    
    mov rbx, [process_array + rax*8]
    test rbx, rbx
    jz .done
    
    ; Clear suspended flag
    and qword [rbx + process_control_block.flags], ~PROCESS_FLAG_SUSPENDED
    
    ; Change task state to ready
    mov rax, [rbx + process_control_block.pcb + task_control_block.tid]
    mov rbx, [task_array + rax*8]
    mov qword [rbx + task_control_block.state], TASK_STATE_READY
    
.done:
    pop rbx
    ret

; String constants
MSG_PROCESS_ID         db "PID: %d", 10, 0
MSG_PROCESS_NAME       db "Name: %s", 10, 0
MSG_PROCESS_STATE      db "State: %d", 10, 0
MSG_PROCESS_FLAGS      db "Flags: 0x%x", 10, 0
MSG_PROCESS_PARENT     db "Parent: %d", 10, 0
MSG_PROCESS_CREATED    db "Created: %d", 10, 0
MSG_PROCESS_CHILDREN   db "Children: %d", 10, 0
MSG_PROCESS_SEPARATOR  db "-------------------", 10, 0

%endif ; VM_PROCESS_MANAGEMENT_ASM
