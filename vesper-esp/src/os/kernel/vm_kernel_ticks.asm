; Virtual ESP OS Kernel - Tick Management Module
; Handles system tick updates and task waiting logic

; Update system ticks and handle task waiting
; Input: None
; Output: None
vm_update_ticks:
    inc qword [system_ticks]
    
    ; Check waiting tasks
    mov rbx, 0
.check_waiting:
    cmp rbx, MAX_TASKS
    jge .ticks_done
    
    mov rcx, [task_array + rbx*8]
    test rcx, rcx
    jz .next_waiting
    
    cmp qword [rcx + task_control_block.state], TASK_STATE_WAITING
    jne .next_waiting
    
    ; Decrement wait ticks
    dec qword [rcx + task_control_block.wait_ticks]
    jnz .next_waiting
    
    ; Task is ready again
    mov qword [rcx + task_control_block.state], TASK_STATE_READY
    mov qword [rcx + task_control_block.wait_ticks], 0
    mov qword [rcx + task_control_block.wait_reason], 0
    
.next_waiting:
    inc rbx
    jmp .check_waiting
    
.ticks_done:
    ret
