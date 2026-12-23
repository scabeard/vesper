; Virtual ESP OS Kernel
; Implements cooperative task scheduler and system call interface
; for the Virtual ESP Malware Lab

%ifndef VM_KERNEL_ASM
%define VM_KERNEL_ASM

; Include configuration
%include "config/isa_config.asm"
%include "config/vm_config.asm"

; Kernel constants
KERNEL_VERSION        equ 0x0100        ; Version 1.0
MAX_TASKS             equ 16            ; Maximum concurrent tasks
KERNEL_STACK_SIZE     equ 1024          ; Kernel stack size in bytes
TASK_STATE_READY      equ 0x01          ; Task ready to run
TASK_STATE_RUNNING    equ 0x02          ; Task currently executing
TASK_STATE_WAITING    equ 0x03          ; Task waiting for I/O
TASK_STATE_TERMINATED equ 0x04          ; Task finished

; System call numbers
SYS_EXIT              equ 0x00          ; Exit current task
SYS_YIELD             equ 0x01          ; Yield to other tasks
SYS_SLEEP             equ 0x02          ; Sleep for ticks
SYS_GET_TIME          equ 0x03          ; Get system time
SYS_GET_TASK_ID       equ 0x04          ; Get current task ID
SYS_PRINT             equ 0x05          ; Print string
SYS_MEM_ALLOC         equ 0x06          ; Allocate memory
SYS_MEM_FREE          equ 0x07          ; Free memory
SYS_FILE_OPEN         equ 0x08          ; Open file
SYS_FILE_READ         equ 0x09          ; Read from file
SYS_FILE_WRITE        equ 0x0A          ; Write to file
SYS_FILE_CLOSE        equ 0x0B          ; Close file
SYS_NET_CONNECT       equ 0x0C          ; Connect to network
SYS_NET_READ          equ 0x0D          ; Read from network
SYS_NET_WRITE         equ 0x0E          ; Write to network
SYS_NET_CLOSE         equ 0x0F          ; Close network connection

; Task Control Block structure
struc task_control_block
.tid:               resq 1              ; Task ID (64-bit)
.state:             resq 1              ; Task state (64-bit)
.priority:          resq 1              ; Task priority (0-255)
.pc:                resq 1              ; Program counter (64-bit)
.sp:                resq 1              ; Stack pointer (64-bit)
.regs:              resq 8              ; Virtual registers V0-V7 (64-bit each)
.kernel_sp:         resq 1              ; Kernel stack pointer (64-bit)
.wait_ticks:        resq 1              ; Ticks to wait (64-bit)
.wait_reason:       resq 1              ; Reason for waiting (64-bit)
.next:              resq 1              ; Next task in list (64-bit pointer)
endstruc

; Kernel data structures
section .data

kernel_initialized   dq 0               ; Kernel initialization flag (64-bit)
current_task_id      dq 0               ; Currently running task ID (64-bit)
task_count          dq 0               ; Number of active tasks (64-bit)
system_ticks        dq 0               ; System tick counter (64-bit)
kernel_stack_ptr    dq 0               ; Current kernel stack pointer (64-bit)

; Task array
task_array:
    times MAX_TASKS dq 0                 ; Array of TCB pointers (64-bit)

; Kernel stack
kernel_stack:
    times KERNEL_STACK_SIZE dq 0
kernel_stack_end:

section .text

; External function declarations
extern vm_heap_alloc
extern vm_print_string
extern sys_mem_alloc
extern sys_mem_free
extern sys_file_open
extern sys_file_read
extern sys_file_write
extern sys_file_close
extern sys_net_connect
extern sys_net_read
extern sys_net_write
extern sys_net_close

; Initialize the virtual OS kernel
; Input: None
; Output: None
vm_kernel_init:
    push rbp
    mov rbp, rsp
    
    ; Initialize kernel data
    mov qword [kernel_initialized], 1
    mov qword [current_task_id], 0
    mov qword [task_count], 0
    mov qword [system_ticks], 0
    
    ; Set up kernel stack
    mov rax, kernel_stack_end
    mov [kernel_stack_ptr], rax
    
    ; Create initial task (Task 0)
    call vm_create_task
    test rax, rax
    jz .init_failed
    
    mov qword [current_task_id], rax
    
    ; Log kernel initialization
    push rax
    mov rax, MSG_KERNEL_INIT
    push rax
    call vm_print_string
    add rsp, 8
    
    mov rax, 1                          ; Success
    jmp .init_done
    
.init_failed:
    mov rax, 0                          ; Failure
    
.init_done:
    pop rbp
    ret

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
    
    cmp [rcx + task_control_block.tid], rax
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

; System call handler
; Input: EAX = system call number, other params in registers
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
    
    ; Get current task
    call vm_get_current_task_ptr
    test rax, rax
    jz .sleep_done
    
    mov rbx, rax
    
    ; Set wait state and ticks
    mov qword [rbx + task_control_block.state], TASK_STATE_WAITING
    mov [rbx + task_control_block.wait_ticks], rax
    mov qword [rbx + task_control_block.wait_reason], 1  ; Sleep reason
    
.sleep_done:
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

; Helper functions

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

; Task control block size constant
tcb_size equ $ - task_control_block

; System call dispatch table (64-bit pointers)
syscall_table:
    dq sys_exit
    dq sys_yield
    dq sys_sleep
    dq sys_get_time
    dq sys_get_task_id
    dq sys_print
    dq sys_mem_alloc
    dq sys_mem_free
    dq sys_file_open
    dq sys_file_read
    dq sys_file_write
    dq sys_file_close
    dq sys_net_connect
    dq sys_net_read
    dq sys_net_write
    dq sys_net_close

; String constants
MSG_KERNEL_INIT db "Virtual OS Kernel initialized", 0

; Calculate sizes
kernel_size equ $ - vm_kernel_init

%endif ; VM_KERNEL_ASM
