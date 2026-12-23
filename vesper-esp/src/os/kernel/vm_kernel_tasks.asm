; Virtual ESP OS Kernel - Task Management Module
; Handles task creation, TCB management, and task lifecycle

; Create a new task
; Input: None
; Output: RAX = Task ID or 0 if failed
vm_create_task:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx
    
    ; Find empty slot in task array
    mov rcx, 0
.find_slot:
    cmp rcx, MAX_TASKS
    jge .no_slots
    
    mov rax, [task_array + rcx*8]
    test rax, rax
    jz .found_slot
    
    inc rcx
    jmp .find_slot
    
.found_slot:
    ; Allocate TCB from heap
    mov rbx, task_control_block_size
    call vm_heap_alloc
    test rax, rax
    jz .alloc_failed
    
    ; Initialize TCB
    mov rbx, rax                        ; TCB pointer
    
    ; Set task ID (first available ID starting from 1)
    mov rdx, 1
.assign_id:
    mov rsi, 0
.check_existing:
    cmp rsi, MAX_TASKS
    jge .id_assigned
    
    mov rdi, [task_array + rsi*8]
    test rdi, rdi
    jz .skip_check
    
    cmp [rdi + task_control_block.tid], rdx
    je .id_in_use
    
.skip_check:
    inc rsi
    jmp .check_existing
    
.id_in_use:
    inc rdx
    jmp .assign_id
    
.id_assigned:
    mov [rbx + task_control_block.tid], rdx
    mov qword [rbx + task_control_block.state], TASK_STATE_READY
    mov qword [rbx + task_control_block.priority], 128  ; Default priority
    mov qword [rbx + task_control_block.pc], 0
    mov qword [rbx + task_control_block.sp], 0
    
    ; Initialize registers to 0
    mov rcx, 8
    mov rdi, rbx
    add rdi, task_control_block.regs
    xor rax, rax
    rep stosq
    
    mov qword [rbx + task_control_block.kernel_sp], 0
    mov qword [rbx + task_control_block.wait_ticks], 0
    mov qword [rbx + task_control_block.wait_reason], 0
    mov qword [rbx + task_control_block.next], 0
    
    ; Add to task array
    mov [task_array + rcx*8], rbx
    inc qword [task_count]
    
    ; Return task ID
    mov rax, [rbx + task_control_block.tid]
    
.cleanup:
    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret
    
.no_slots:
    mov rax, 0                          ; No slots available
    jmp .cleanup
    
.alloc_failed:
    mov rax, 0                          ; Allocation failed
    jmp .cleanup
