; Virtual ESP OS Kernel - Helper Functions Module
; Contains utility functions for kernel operations

; Get pointer to current task's TCB
; Input: None
; Output: RAX = TCB pointer or 0 if not found
vm_get_current_task_ptr:
    push rbx
    push rcx
    
    mov rax, [current_task_id]
    test rax, rax
    jz .not_found
    
    mov rbx, 0
.find_task:
    cmp rbx, MAX_TASKS
    jge .not_found
    
    mov rcx, [task_array + rbx*8]
    test rcx, rcx
    jz .next_task_ptr
    
    cmp [rcx + task_control_block.tid], rax
    je .found_task_ptr
    
.next_task_ptr:
    inc rbx
    jmp .find_task
    
.found_task_ptr:
    mov rax, rcx
    jmp .ptr_done
    
.not_found:
    xor rax, rax
    
.ptr_done:
    pop rcx
    pop rbx
    ret
