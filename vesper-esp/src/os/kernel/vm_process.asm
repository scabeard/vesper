; Virtual ESP Process Management - Main Module
; Orchestrates all process management functionality
; Handles task lifecycle, creation, termination, and management
; for the Virtual ESP Malware Lab

%ifndef VM_PROCESS_MAIN_ASM
%define VM_PROCESS_MAIN_ASM

; Include all process management modules
%include "vm_process_data.asm"
%include "vm_process_init.asm"
%include "vm_process_creation.asm"
%include "vm_process_management.asm"
%include "vm_process_termination.asm"
%include "vm_process_info.asm"

; Main process management interface
; This module provides the unified interface for all process operations

; Initialize complete process management subsystem
; Input: None
; Output: None
vm_process_management_init:
    call vm_process_init
    ret

; Create a new process with specified parameters
; Input: RBX = process name pointer, RCX = flags
; Output: RAX = Task ID or 0 if failed
vm_process_create:
    call vm_create_process
    ret

; Terminate a process by ID
; Input: RAX = Task ID, RBX = exit code
; Output: None
vm_process_terminate:
    call vm_terminate_process
    ret

; Get detailed process information
; Input: RAX = Task ID
; Output: RAX = PCB pointer or 0 if not found
vm_process_get_info:
    call vm_get_process_info
    ret

; Display all running processes
; Input: None
; Output: None (prints to console)
vm_process_list_all:
    call vm_list_processes
    ret

; Force kill a process
; Input: RAX = Task ID
; Output: None
vm_process_kill:
    call vm_kill_process
    ret

; Suspend a process
; Input: RAX = Task ID
; Output: None
vm_process_suspend:
    call vm_suspend_process
    ret

; Resume a suspended process
; Input: RAX = Task ID
; Output: None
vm_process_resume:
    call vm_resume_process
    ret

; Print detailed information about a specific process
; Input: RAX = Task ID
; Output: None
vm_process_print_details:
    call vm_print_process_info
    ret

%endif ; VM_PROCESS_MAIN_ASM
