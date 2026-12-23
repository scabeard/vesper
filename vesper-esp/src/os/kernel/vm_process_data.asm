; Virtual ESP Process Management - Data Module
; Defines process data structures, constants, and global variables

%ifndef VM_PROCESS_DATA_ASM
%define VM_PROCESS_DATA_ASM

; Include kernel definitions
%include "vm_kernel.asm"

; Process management constants
MAX_PROCESS_NAME_LEN  equ 32            ; Maximum process name length
PROCESS_FLAG_SYSTEM   equ 0x01          ; System process (protected)
PROCESS_FLAG_USER     equ 0x02          ; User process
PROCESS_FLAG_CRITICAL equ 0x04          ; Critical process (cannot be killed)
PROCESS_FLAG_SUSPENDED equ 0x08         ; Process suspended

; Process Control Block extension
struc process_control_block
.pcb:               resb task_control_block_size  ; Embedded TCB
.name:              resb MAX_PROCESS_NAME_LEN     ; Process name
.flags:             resq 1                        ; Process flags (64-bit)
.parent_tid:        resq 1                        ; Parent task ID (64-bit)
.create_time:       resq 1                        ; Creation timestamp (64-bit)
.exit_code:         resq 1                        ; Exit code (64-bit)
.child_count:       resq 1                        ; Number of child processes (64-bit)
.children:          resq MAX_TASKS                ; Array of child TIDs (64-bit)
endstruc

; Process management data
section .data

; Process array (extended TCBs) - 64-bit pointers
process_array:
    times MAX_TASKS dq 0                 ; Array of PCB pointers (64-bit)

; Process name strings
process_names:
    db "idle", 0
    db "init", 0
    db "shell", 0
    db "scanner", 0
    db "exfiltrator", 0
    db "privilege_escalator", 0
    db "network_manager", 0
    db "file_manager", 0

; Default process names - 64-bit pointers
default_process_names:
    dq process_names + 0      ; idle
    dq process_names + 6      ; init  
    dq process_names + 12     ; shell
    dq process_names + 19     ; scanner
    dq process_names + 29     ; exfiltrator
    dq process_names + 43     ; privilege_escalator
    dq process_names + 65     ; network_manager
    dq process_names + 81     ; file_manager
    times (MAX_TASKS - 8) dq 0

%endif ; VM_PROCESS_DATA_ASM
