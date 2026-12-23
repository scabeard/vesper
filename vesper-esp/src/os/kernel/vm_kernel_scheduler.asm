; Virtual ESP OS Kernel - Scheduler Module
; Handles task scheduling and context switching

; Schedule next task to run
; Input: None
; Output: None (may not return if task switch occurs)
vm_schedule:
    push rbp
    mov rbp, rsp
    push rax
    push rbx
    push rcx
    push rdx
    
    ; Check if kernel is initialized
    cmp qword [kernel_initialized], 0
    je .no_schedule
    
    ; Get current task
    mov rax, [current_task_id]
    test rax, rax
    jz .no_current_task
    
    mov rbx, 0
.find_current:
    cmp rbx, MAX_TASKS
    jge .no_current_found
    
    mov rcx, [task_array + rbx*8]
    test rcx, rcx
    jz .next_task_slot
    
    cmp qword [rcx + task_control_block.tid], rax
    je .current_found
    
.next_task_slot:
    inc rbx
    jmp .find_current
    
.current_found:
    ; Save current task state (registers already saved by caller)
    ; Update task state if needed (handled by caller)
    
.no_current_found:
    ; Find next ready task
    mov rbx, 0
.find_ready:
    cmp rbx, MAX_TASKS
    jge .no_ready_task
    
    mov rcx, [task_array + rbx*8]
    test rcx, rcx
    jz .skip_not_ready
    
    cmp qword [rcx + task_control_block.state], TASK_STATE_READY
    je .task_ready
    
.skip_not_ready:
    inc rbx
    jmp .find_ready
    
.task_ready:
    ; Switch to found task
    mov rax, [rcx + task_control_block.tid]
    mov [current_task_id], rax
    
    ; Restore task state
    mov rsp, [rcx + task_control_block.sp]
    
    ; Restore registers (this will be handled by dispatcher)
    mov rax, [rcx + task_control_block.pc]
    
    pop rdx
    pop rcx
    pop rbx
    pop rax
    pop rbp
    ret                             ; Return to dispatcher with new PC
    
.no_ready_task:
    ; No ready tasks, return to current or idle
    pop rdx
    pop rcx
    pop rbx
    pop rax
    pop rbp
    ret
    
.no_current_task:
.no_schedule:
    pop rdx
    pop rcx
    pop rbx
    pop rax
    pop rbp
    ret
