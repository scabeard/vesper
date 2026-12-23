; Virtual ESP Process Utilities
; Process enumeration, search, and monitoring tools
; for the Virtual ESP Malware Lab
;
; Expects the kernel module to be included first (task_array, MAX_TASKS,
; task_control_block structure and kernel constants).

%ifndef VM_PROCESS_TOOLS_ASM
%define VM_PROCESS_TOOLS_ASM

; Process search modes
PROCESS_SEARCH_NAME   equ 1             ; Search by program name
PROCESS_SEARCH_PID    equ 2             ; Search by process ID

; Process monitoring modes
MONITOR_ALL           equ 0xFF          ; Monitor all task slots

extern vm_print_string
extern vm_print_formatted

section .data

MSG_PROC_LIST_HEADER  db "=== Virtual ESP Process List ===", 10, 0
MSG_PROC_LIST_ENTRY   db "  TCB slot %d: active task (TCB at 0x%08X)", 10, 0
MSG_PROC_LIST_EMPTY   db "  (no active tasks)", 10, 0
MSG_PROC_SEARCH_HIT   db "Process Search: task %d found in slot %d", 10, 0
MSG_PROC_SEARCH_MISS  db "Process Search: task %d not found", 10, 0
MSG_PROC_MONITOR      db "Process Monitor: watching %d task slot(s)", 10, 0

section .text

; -----------------------------------------------------------------------------
; List all active processes by walking the kernel task array
; Input: None
; Output: EAX = number of active tasks found
; -----------------------------------------------------------------------------
vm_process_list:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx

    push dword MSG_PROC_LIST_HEADER
    call vm_print_string
    add rsp, 8

    xor ebx, ebx                        ; Slot index
    xor edx, edx                        ; Active task count

.list_loop:
    cmp ebx, MAX_TASKS
    jge .list_done

    mov rax, [task_array + rbx*8]       ; TCB pointer (64-bit)
    test rax, rax
    jz .list_next

    ; Print active task entry
    push rax                            ; TCB address
    push rbx                            ; Slot index
    push dword MSG_PROC_LIST_ENTRY
    call vm_print_formatted
    add rsp, 24

    inc edx                             ; Count active task

.list_next:
    inc ebx
    jmp .list_loop

.list_done:
    test edx, edx
    jnz .list_has_tasks

    push dword MSG_PROC_LIST_EMPTY
    call vm_print_string
    add rsp, 8

.list_has_tasks:
    mov eax, edx                        ; Return active count

    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret

; -----------------------------------------------------------------------------
; Search for a process by task ID
; Input: EAX = task ID to find
; Output: EAX = slot index if found, -1 otherwise
; -----------------------------------------------------------------------------
vm_process_search:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx

    mov edx, eax                        ; Task ID to find
    xor ebx, ebx                        ; Slot index

.search_loop:
    cmp ebx, MAX_TASKS
    jge .search_miss

    mov rax, [task_array + rbx*8]       ; TCB pointer
    test rax, rax
    jz .search_next

    cmp [rax + task_control_block.tid], rdx
    je .search_hit

.search_next:
    inc ebx
    jmp .search_loop

.search_hit:
    ; Print hit message
    push rbx                            ; Slot index
    push rdx                            ; Task ID
    push dword MSG_PROC_SEARCH_HIT
    call vm_print_formatted
    add rsp, 24

    mov eax, ebx                        ; Return slot index
    jmp .search_done

.search_miss:
    push rdx                            ; Task ID
    push dword MSG_PROC_SEARCH_MISS
    call vm_print_formatted
    add rsp, 16

    mov eax, -1                         ; Not found

.search_done:
    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret

; -----------------------------------------------------------------------------
; Monitor process table (prints watch status)
; Input: None
; Output: EAX = 1 on success
; -----------------------------------------------------------------------------
vm_process_monitor:
    push rbp
    mov rbp, rsp

    push MAX_TASKS                      ; Slots watched
    push dword MSG_PROC_MONITOR
    call vm_print_formatted
    add rsp, 16

    mov eax, 1                          ; Success
    pop rbp
    ret

%endif ; VM_PROCESS_TOOLS_ASM
