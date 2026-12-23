; Virtual ESP Process Management - Termination Module
; Handles process termination and cleanup

%ifndef VM_PROCESS_TERMINATION_ASM
%define VM_PROCESS_TERMINATION_ASM

; Include process data definitions (includes kernel)
%include "vm_process_data.asm"

; Terminate a process
; Input: RAX = Task ID, RBX = exit code
; Output: None
vm_terminate_process:
    push rbp
    mov rbp, rsp
    push rax
    push rbx
    push rcx
    push rdx
    
    ; Get process PCB
    mov rcx, [process_array + rax*8]
    test rcx, rcx
    jz .invalid_process
    
    ; Check if critical process
    mov rdx, [rcx + process_control_block.flags]
    test rdx, rdx
    jz .critical_process
    
    ; Set exit code
    mov [rcx + process_control_block.exit_code], rbx
    
    ; Terminate all child processes
    call vm_terminate_children
    
    ; Update task state
    mov rdx, [rcx + process_control_block.pcb + task_control_block.tid]
    mov rbx, [task_array + rdx*8]
    mov qword [rbx + task_control_block.state], TASK_STATE_TERMINATED
    
    ; Remove from process arrays
    mov qword [process_array + rdx*8], 0
    mov qword [task_array + rdx*8], 0
    
    ; Decrement task count
    dec qword [task_count]
    
.invalid_process:
.critical_process:
    pop rdx
    pop rcx
    pop rbx
    pop rax
    pop rbp
    ret

; Terminate all child processes
; Input: RCX = parent PCB pointer
; Output: None
vm_terminate_children:
    push rax
    push rbx
    push rcx
    push rdx
    
    mov rbx, rcx
    mov rcx, [rbx + process_control_block.child_count]
    test rcx, rcx
    jz .no_children_term
    
    mov rdx, 0
.terminate_child:
    cmp rdx, MAX_TASKS
    jge .children_done
    
    mov rax, [rbx + process_control_block.children + rdx*8]
    test rax, rax
    jz .next_child
    
    ; Recursively terminate child
    push rax
    push qword 0                      ; Exit code 0
    call vm_terminate_process
    add rsp, 16
    
    ; Clear child entry
    mov qword [rbx + process_control_block.children + rdx*8], 0
    
.next_child:
    inc rdx
    loop .terminate_child
    
.no_children_term:
.children_done:
    mov qword [rbx + process_control_block.child_count], 0
    
.cleanup:
    pop rdx
    pop rcx
    pop rbx
    pop rax
    ret

%endif ; VM_PROCESS_TERMINATION_ASM
