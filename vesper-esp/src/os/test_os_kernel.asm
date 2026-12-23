; Virtual ESP OS Kernel Test Program
; Demonstrates Phase 3: Operating System Kernel and System Utilities
; for the Virtual ESP Malware Lab

%ifndef TEST_OS_KERNEL_ASM
%define TEST_OS_KERNEL_ASM

; Include all OS components
%include "kernel/vm_kernel.asm"
%include "kernel/vm_process.asm"
%include "kernel/vm_interrupts.asm"
%include "utils/memory/vm_memory_tools_main.asm"
%include "utils/vm_process_tools.asm"
%include "utils/vm_network_tools.asm"
%include "utils/vm_file_tools.asm"

section .data

; Test program information
test_program_name db "OS Kernel Test", 0
test_version      db "Phase 3 - Complete", 0

; Test messages
msg_test_start    db "=== Virtual ESP OS Kernel Test ===", 10, 0
msg_test_end      db "=== Test Complete ===", 10, 0
msg_kernel_init   db "Initializing Virtual OS Kernel...", 10, 0
msg_process_test  db "Testing Process Management...", 10, 0
msg_memory_test   db "Testing Memory Tools...", 10, 0
msg_network_test  db "Testing Network Tools...", 10, 0
msg_file_test     db "Testing File Tools...", 10, 0
msg_interrupt_test db "Testing Interrupt System...", 10, 0

section .text

; Main test entry point
; Input: None
; Output: None
test_os_kernel_main:
    push rbp
    mov rbp, rsp
    push rax
    push rbx
    push rcx
    push rdx
    
    ; Print test header
    push dword msg_test_start
    call vm_print_string
    add rsp, 8
    
    ; Initialize OS kernel
    push dword msg_kernel_init
    call vm_print_string
    add rsp, 8
    
    call vm_kernel_init
    call vm_process_init
    call vm_interrupt_init
    
    ; Test process management
    push dword msg_process_test
    call vm_print_string
    add rsp, 8
    
    call test_process_management
    
    ; Test memory tools
    push dword msg_memory_test
    call vm_print_string
    add rsp, 8
    
    call test_memory_tools
    
    ; Test network tools
    push dword msg_network_test
    call vm_print_string
    add rsp, 8
    
    call test_network_tools
    
    ; Test file tools
    push dword msg_file_test
    call vm_print_string
    add rsp, 8
    
    call test_file_tools
    
    ; Test interrupt system
    push dword msg_interrupt_test
    call vm_print_string
    add rsp, 8
    
    call test_interrupt_system
    
    ; Print test completion
    push dword msg_test_end
    call vm_print_string
    add rsp, 8
    
    pop rdx
    pop rcx
    pop rbx
    pop rax
    pop rbp
    ret

; Test process management functionality
; Input: None
; Output: None
test_process_management:
    push rbp
    mov rbp, rsp
    push rax
    push rbx
    push rcx
    push rdx
    
    ; Create test processes
    mov ebx, test_program_name
    mov ecx, PROCESS_FLAG_USER
    call vm_create_process
    
    test eax, eax
    jz .process_test_failed
    
    push rax
    push dword MSG_TEST_PROCESS_CREATED
    call vm_print_formatted
    add rsp, 16
    
    ; List all processes
    call vm_process_list
    
    ; Test process search
    mov eax, PROCESS_SEARCH_NAME
    mov ebx, test_program_name
    mov ecx, 0                        ; Search all
    call vm_process_search
    
    ; Test process monitoring
    mov eax, MONITOR_ALL
    call vm_process_monitor
    
    jmp .process_test_done
    
.process_test_failed:
    push dword MSG_PROCESS_CREATE_FAILED
    call vm_print_string
    add rsp, 8
    
.process_test_done:
    pop rdx
    pop rcx
    pop rbx
    pop rax
    pop rbp
    ret

; Test memory inspection tools
; Input: None
; Output: None
test_memory_tools:
    push rbp
    mov rbp, rsp
    push rax
    push rbx
    push rcx
    push rdx
    
    ; Analyze memory usage
    call vm_mem_analyze
    
    ; Dump memory (first 256 bytes)
    xor eax, eax                      ; Start at 0
    mov ebx, 256                      ; 256 bytes
    call vm_mem_dump
    
    ; Search for pattern (0x41 = 'A')
    mov eax, 0x41
    xor ebx, ebx                      ; Start at 0
    mov ecx, 256                      ; Search 256 bytes
    call vm_mem_search
    
    ; Fill memory with pattern
    xor eax, eax                      ; Start at 0
    mov ebx, 64                       ; 64 bytes
    mov ecx, 0xAA                     ; Pattern
    call vm_mem_fill
    
    ; Detect patterns
    xor eax, eax                      ; Start at 0
    mov ebx, 64                       ; 64 bytes
    call vm_mem_detect_patterns
    
    pop rdx
    pop rcx
    pop rbx
    pop rax
    pop rbp
    ret

; Test network diagnostic tools
; Input: None
; Output: None
test_network_tools:
    push rbp
    mov rbp, rsp
    push rax
    push rbx
    push rcx
    push rdx
    
    ; Initialize network tools
    call vm_network_tools_init
    
    ; Test port scan (localhost, ports 1-10)
    xor eax, eax                      ; Localhost (0.0.0.0)
    mov ebx, 1                        ; Start port
    mov ecx, 10                       ; End port
    mov edx, SCAN_TCP_CONNECT         ; TCP connect scan
    call vm_network_port_scan
    
    ; Test ping sweep (localhost range)
    xor eax, eax                      ; Start IP (0.0.0.0)
    mov ebx, eax                      ; End IP (0.0.0.0)
    call vm_network_ping_sweep
    
    ; Test bandwidth test (would need actual target)
    ; For now, skip actual network test
    
    ; Monitor network
    call vm_network_monitor
    
    pop rdx
    pop rcx
    pop rbx
    pop rax
    pop rbp
    ret

; Test file system utilities
; Input: None
; Output: None
test_file_tools:
    push rbp
    mov rbp, rsp
    push rax
    push rbx
    push rcx
    push rdx
    
    ; Initialize file tools
    call vm_file_tools_init
    
    ; List current directory
    push dword current_directory
    call vm_dir_list
    add rsp, 8
    
    ; Search for files (name-based)
    mov eax, SEARCH_BY_NAME
    mov ebx, test_program_name
    xor ecx, ecx                      ; Current directory
    call vm_file_search
    
    ; Analyze a test file (would need actual file)
    ; For now, skip actual file analysis
    
    ; Test file encryption (would need actual files)
    ; For now, skip actual encryption test
    
    pop rdx
    pop rcx
    pop rbx
    pop rax
    pop rbp
    ret

; Test interrupt system
; Input: None
; Output: None
test_interrupt_system:
    push rbp
    mov rbp, rsp
    push rax
    push rbx
    push rcx
    push rdx
    
    ; Test timer interrupt
    mov eax, TIMER_IRQ
    call vm_handle_interrupt
    
    ; Test system call interrupt
    mov eax, SYSCALL_IRQ
    call vm_handle_interrupt
    
    ; Test exception handling
    mov eax, 0                        ; Division by zero
    call vm_handle_interrupt
    
    ; Get interrupt statistics
    mov eax, TIMER_IRQ
    call vm_get_interrupt_stats
    
    push rax
    push dword MSG_INTERRUPT_STATS
    call vm_print_formatted
    add rsp, 16
    
    pop rdx
    pop rcx
    pop rbx
    pop rax
    pop rbp
    ret

; String constants for test messages
MSG_TEST_PROCESS_CREATED       db "Process created with PID: %d", 10, 0
MSG_PROCESS_CREATE_FAILED db "Failed to create process", 10, 0
MSG_INTERRUPT_STATS       db "Timer interrupts: %d", 10, 0

%endif ; TEST_OS_KERNEL_ASM
