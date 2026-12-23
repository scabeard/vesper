; Virtual ESP Process Management - Creation Module
; Handles process creation and initialization

; Create a new process
; Input: RBX = process name pointer, RCX = flags
; Output: RAX = Task ID or 0 if failed
vm_create_process:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    
    ; Create base task
    call vm_create_task
    test rax, rax
    jz .create_failed
    
    mov rdx, rax                        ; Save task ID
    mov rsi, rax                        ; Task ID in RSI
    
    ; Find the created TCB
    mov rdi, 0
.find_tcb:
    cmp rdi, MAX_TASKS
    jge .not_found
    
    mov rbx, [task_array + rdi*8]
    test rbx, rbx
    jz .next_tcb
    
    cmp [rbx + task_control_block.tid], rsi
    je .tcb_found
    
.next_tcb:
    inc rdi
    jmp .find_tcb
    
.not_found:
    mov rax, 0
    jmp .cleanup
    
.tcb_found:
    ; Allocate PCB (larger than TCB)
    mov rax, process_control_block_size
    call vm_heap_alloc
    test rax, rax
    jz .pcb_alloc_failed
    
    mov rdi, rax                        ; PCB pointer
    
    ; Copy TCB to PCB
    mov rcx, task_control_block_size
    mov rsi, rbx                        ; Source TCB
    rep movsb
    
    ; Initialize process-specific fields
    mov rsi, rdi
    add rsi, process_control_block.name
    
    ; Copy process name
    test rbx, rbx                       ; Check if name provided
    jz .use_default_name
    
    ; Copy provided name
    mov rdi, [rbp + 16]                 ; Process name parameter
    mov rcx, MAX_PROCESS_NAME_LEN - 1
.copy_name:
    cmp byte [rdi], 0
    je .name_copied
    cmp rcx, 0
    je .name_copied
    mov al, [rdi]
    mov [rsi], al
    inc rdi
    inc rsi
    dec rcx
    jmp .copy_name
    
.use_default_name:
    ; Use default name based on task ID
    mov rax, [rbp + 8]                  ; Task ID
    cmp rax, 8
    jge .use_generic_name
    
    mov rbx, [default_process_names + rax*8]
    mov rdi, rbx
    mov rcx, MAX_PROCESS_NAME_LEN - 1
    jmp .copy_name
    
.use_generic_name:
    mov qword [rsi], 'proc'
    mov dword [rsi + 4], 'ess'
    mov byte [rsi + 8], 0
    
.name_copied:
    ; Zero terminate and pad name
    mov byte [rsi], 0
    mov rcx, MAX_PROCESS_NAME_LEN
    sub rcx, rsi
    add rcx, [rbp + 16]
    mov al, 0
    rep stosb
    
    ; Set process flags
    mov rax, [rbp + 8]                  ; Task ID
    mov rbx, [task_array + rax*8]       ; Get TCB
    mov qword [rbx + task_control_block.state], TASK_STATE_READY
    
    ; Set PCB flags
    mov rax, [rbp + 8]
    mov rbx, [task_array + rax*8]
    add rbx, task_control_block_size    ; Skip to PCB area
    mov rax, [rbp + 24]                 ; Flags parameter
    mov qword [rbx + process_control_block.flags], rax
    
    ; Set parent task
    mov rax, [current_task_id]
    mov [rbx + process_control_block.parent_tid], rax
    
    ; Set creation time
    mov rax, [system_ticks]
    mov [rbx + process_control_block.create_time], rax
    
    ; Set exit code to 0
    mov qword [rbx + process_control_block.exit_code], 0
    
    ; Initialize child tracking
    mov rcx, MAX_TASKS
    mov rdi, rbx
    add rdi, process_control_block.children
    xor rax, rax
    rep stosq
    
    ; Replace TCB pointer with PCB pointer in task array
    mov rax, [rbp + 8]                  ; Task ID
    mov [task_array + rax*8], rdi       ; Store PCB pointer
    
    ; Add to process array
    mov rax, [rbp + 8]
    mov [process_array + rax*8], rdi
    
    ; Update parent's child list
    mov rax, [current_task_id]
    test rax, rax
    jz .no_parent
    
    mov rbx, [task_array + rax*8]
    test rbx, rbx
    jz .no_parent
    
    ; Find next available child slot
    mov rcx, 0
.find_child_slot:
    cmp rcx, MAX_TASKS
    jge .child_slot_full
    
    cmp qword [rbx + process_control_block.children + rcx*8], 0
    je .child_slot_found
    
    inc rcx
    jmp .find_child_slot
    
.child_slot_found:
    mov rax, [rbp + 8]                  ; New child task ID
    mov [rbx + process_control_block.children + rcx*8], rax
    
    ; Increment child count
    inc qword [rbx + process_control_block.child_count]
    
.child_slot_full:
.no_parent:
    ; Return task ID
    mov rax, [rbp + 8]
    
.cleanup:
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret
    
.create_failed:
    mov rax, 0
    jmp .cleanup
    
.pcb_alloc_failed:
    ; Clean up TCB since PCB allocation failed
    mov rax, [rbp + 8]
    mov rbx, [task_array + rax*8]
    test rbx, rbx
    jz .alloc_failed_cleanup
    
    ; Use sys_mem_free instead of vm_heap_free
    push rbx
    call sys_mem_free
    add rsp, 8
    
    ; Remove from task array
    mov qword [task_array + rax*8], 0
    
.alloc_failed_cleanup:
    mov rax, 0
    jmp .cleanup
