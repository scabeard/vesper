; Virtual ESP Process Management - Information Module
; Handles process information retrieval and listing

%ifndef VM_PROCESS_INFO_ASM
%define VM_PROCESS_INFO_ASM

; Include kernel definitions
%include "vm_kernel.asm"

; Get process information
; Input: RAX = Task ID
; Output: RAX = PCB pointer or 0 if not found
vm_get_process_info:
    push rbx
    
    cmp rax, MAX_TASKS
    jae .invalid_tid
    
    mov rbx, [process_array + rax*8]
    test rbx, rbx
    jz .not_found
    
    mov rax, rbx
    jmp .done
    
.invalid_tid:
.not_found:
    xor rax, rax
    
.done:
    pop rbx
    ret

; List all processes
; Input: None
; Output: None (prints to console)
vm_list_processes:
    push rbp
    mov rbp, rsp
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    
    ; Print header
    mov rax, MSG_PROCESS_LIST_HEADER
    push rax
    call vm_print_string
    add rsp, 8
    
    ; Iterate through all processes
    mov rcx, 0
.list_loop:
    cmp rcx, MAX_TASKS
    jge .list_done
    
    mov rbx, [process_array + rcx*8]
    test rbx, rbx
    jz .next_process
    
    ; Print basic process info
    mov rax, MSG_PROCESS_ITEM
    push rax
    call vm_print_string
    add rsp, 8
    
    mov rax, MSG_PROCESS_ID
    push rax
    call vm_print_string
    add rsp, 8
    
    mov rax, MSG_PROCESS_NEWLINE
    push rax
    call vm_print_string
    add rsp, 8
    
.next_process:
    inc rcx
    jmp .list_loop
    
.list_done:
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    pop rbp
    ret

; Kill a process (force terminate)
; Input: RAX = Task ID
; Output: None
vm_kill_process:
    push rax
    push qword 255                    ; Kill signal as exit code
    call vm_terminate_process
    add rsp, 16
    ret

; String constants
MSG_PROCESS_LIST_HEADER db "=== Process List ===", 10, 0
MSG_PROCESS_ITEM        db "Process: ", 0
MSG_PROCESS_NEWLINE     db 10, 0

%endif ; VM_PROCESS_INFO_ASM
