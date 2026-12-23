; Virtual ESP OS Kernel - Modular Version
; Implements cooperative task scheduler and system call interface
; for the Virtual ESP Malware Lab

%ifndef VM_KERNEL_MODULAR_ASM
%define VM_KERNEL_MODULAR_ASM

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
extern vm_heap_free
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

; Include modular components
%include "vm_kernel_init.asm"
%include "vm_kernel_tasks.asm"
%include "vm_kernel_scheduler.asm"
%include "vm_kernel_syscalls.asm"
%include "vm_kernel_helpers.asm"
%include "vm_kernel_ticks.asm"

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

%endif ; VM_KERNEL_MODULAR_ASM
