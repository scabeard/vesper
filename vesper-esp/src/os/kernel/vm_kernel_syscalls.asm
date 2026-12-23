; Virtual ESP OS Kernel - System Calls Module
; Handles system call dispatching and implementations

; System call handler
; Input: RAX = system call number, other params in registers
; Output: Return value in RAX
vm_syscall:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    
    ; Check if kernel is initialized
    cmp qword [kernel_initialized], 0
    je .invalid_syscall
    
    ; Dispatch based on system call number
    cmp rax, SYS_NET_CLOSE
    ja .invalid_syscall
    
    ; Jump table for system calls
    jmp [syscall_table + rax*8]
    
.invalid_syscall:
    mov rax, -1                         ; Invalid system call
    jmp .syscall_done
    
.syscall_done:
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret

; System call implementations

; sys_exit - Terminate current task
; Input: RAX = exit code
; Output: None (task terminated)
sys_exit:
    push rbp
    mov rbp, rsp
    
    ; Mark current task as terminated
    call vm_get_current_task_ptr
    test rax, rax
    jz .exit_done
    
    mov qword [rax + task_control_block.state], TASK_STATE_TERMINATED
    
.exit_done:
    pop rbp
    ret

; sys_yield - Yield CPU to other tasks
; Input: None
; Output: None
sys_yield:
    push rbp
    mov rbp, rsp
    
    ; Mark current task as ready (if not waiting)
    call vm_get_current_task_ptr
    test rax, rax
    jz .yield_done
    
    cmp qword [rax + task_control_block.state], TASK_STATE_WAITING
    je .yield_done
    
    mov qword [rax + task_control_block.state], TASK_STATE_READY
    
.yield_done:
    pop rbp
    ret

; sys_sleep - Sleep for specified ticks
; Input: RAX = number of ticks to sleep
; Output: None
sys_sleep:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    
    ; Save the sleep duration (original RAX) in rcx
    mov rcx, rax                        ; rcx = sleep duration
    
    ; Get current task
    call vm_get_current_task_ptr
    test rax, rax
    jz .sleep_done
    
    mov rbx, rax                        ; rbx = TCB pointer
    
    ; Set wait state and ticks
    mov qword [rbx + task_control_block.state], TASK_STATE_WAITING
    mov qword [rbx + task_control_block.wait_ticks], rcx  ; Store sleep duration
    mov qword [rbx + task_control_block.wait_reason], 1  ; Sleep reason
    
.sleep_done:
    pop rcx
    pop rbx
    pop rbp
    ret

; sys_get_time - Get system time in ticks
; Input: None
; Output: RAX = current system ticks
sys_get_time:
    mov rax, [system_ticks]
    ret

; sys_get_task_id - Get current task ID
; Input: None
; Output: RAX = current task ID
sys_get_task_id:
    mov rax, [current_task_id]
    ret

; sys_print - Print string to console
; Input: RAX = string pointer
; Output: None
sys_print:
    push rbp
    mov rbp, rsp
    
    test rax, rax
    jz .print_done
    
    push rax
    call vm_print_string
    add rsp, 8
    
.print_done:
    pop rbp
    ret

; sys_mem_alloc - Allocate memory from heap
; Input: RAX = size in bytes
; Output: RAX = pointer to allocated memory or 0 on failure
sys_mem_alloc:
    push rbp
    mov rbp, rsp
    
    test rax, rax
    jz .alloc_failed
    
    push rax
    call vm_heap_alloc
    add rsp, 8
    
.alloc_done:
    pop rbp
    ret
    
.alloc_failed:
    xor rax, rax
    jmp .alloc_done

; sys_mem_free - Free allocated memory
; Input: RAX = pointer to memory
; Output: None
sys_mem_free:
    push rbp
    mov rbp, rsp
    
    test rax, rax
    jz .free_done
    
    push rax
    call vm_heap_free
    add rsp, 8
    
.free_done:
    pop rbp
    ret

; sys_file_open - Open file
; Input: RAX = filename pointer
; Output: RAX = file descriptor or -1 on error
sys_file_open:
    push rbp
    mov rbp, rsp
    
    test rax, rax
    jz .file_error
    
    ; For now, return error (not implemented)
    mov rax, -1
    
.file_done:
    pop rbp
    ret
    
.file_error:
    mov rax, -1
    jmp .file_done

; sys_file_read - Read from file
; Input: RAX = file descriptor, RBX = buffer, RCX = size
; Output: RAX = bytes read or -1 on error
sys_file_read:
    push rbp
    mov rbp, rsp
    
    ; For now, return error (not implemented)
    mov rax, -1
    
    pop rbp
    ret

; sys_file_write - Write to file
; Input: RAX = file descriptor, RBX = buffer, RCX = size
; Output: RAX = bytes written or -1 on error
sys_file_write:
    push rbp
    mov rbp, rsp
    
    ; For now, return error (not implemented)
    mov rax, -1
    
    pop rbp
    ret

; sys_file_close - Close file
; Input: RAX = file descriptor
; Output: RAX = 0 on success, -1 on error
sys_file_close:
    push rbp
    mov rbp, rsp
    
    ; For now, return success
    xor rax, rax
    
    pop rbp
    ret

; sys_net_connect - Connect to network
; Input: RAX = IP address, RBX = port
; Output: RAX = socket descriptor or -1 on error
sys_net_connect:
    push rbp
    mov rbp, rsp
    
    ; For now, return error (not implemented)
    mov rax, -1
    
    pop rbp
    ret

; sys_net_read - Read from network
; Input: RAX = socket descriptor, RBX = buffer, RCX = size
; Output: RAX = bytes read or -1 on error
sys_net_read:
    push rbp
    mov rbp, rsp
    
    ; For now, return error (not implemented)
    mov rax, -1
    
    pop rbp
    ret

; sys_net_write - Write to network
; Input: RAX = socket descriptor, RBX = buffer, RCX = size
; Output: RAX = bytes written or -1 on error
sys_net_write:
    push rbp
    mov rbp, rsp
    
    ; For now, return error (not implemented)
    mov rax, -1
    
    pop rbp
    ret

; sys_net_close - Close network connection
; Input: RAX = socket descriptor
; Output: RAX = 0 on success, -1 on error
sys_net_close:
    push rbp
    mov rbp, rsp
    
    ; For now, return success
    xor rax, rax
    
    pop rbp
    ret
