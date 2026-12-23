; ============================================================================
; External Binary Loader Test Program
; Tests loading and executing external .vsp programs
; ============================================================================

bits 64
section .text

; Include configuration
%include "config/isa_config.asm"
%include "config/vm_config.asm"
%include "data/externs.asm"

; External references
extern vm_load_program
extern vm_execute_program
extern vm_run_external_binary
extern vm_print_string
extern vm_print_number

; Test program constants
TEST_BINARY_NAME:     db "test_program.vsp", 0
LOADER_TEST_SUCCESS:  db "External binary loaded and executed successfully", 10, 0
LOADER_TEST_FAILED:   db "Failed to load external binary: error code ", 0
LOADER_TEST_START:    db "Starting external binary loader test...", 10, 0

; ============================================================================
; Main test entry point
; ============================================================================
global test_external_loader
test_external_loader:
    push rbp
    mov rbp, rsp
    
    ; Print test start message
    push dword LOADER_TEST_START
    call vm_print_string
    add esp, 4
    
    ; Test 1: Load external binary
    mov rdi, TEST_BINARY_NAME
    call vm_load_program
    
    test rax, rax
    jle .load_test_failed
    
    ; Print success message
    push dword LOADER_TEST_SUCCESS
    call vm_print_string
    add esp, 4
    
    ; Test 2: Execute loaded program
    call vm_execute_program
    
    test rax, rax
    jle .exec_test_failed
    
    ; Both tests passed
    mov rax, 1
    jmp .test_done

.load_test_failed:
    ; Print failure message with error code
    push dword LOADER_TEST_FAILED
    call vm_print_string
    add esp, 4
    
    ; Print error code
    mov rax, rax
    call vm_print_number
    
    mov rax, 0
    jmp .test_done

.exec_test_failed:
    ; Execution failed
    mov rax, 0

.test_done:
    pop rbp
    ret

; ============================================================================
; Combined test function
; ============================================================================
global test_external_binary
test_external_binary:
    push rbp
    mov rbp, rsp
    
    ; Use combined loader function
    mov rdi, TEST_BINARY_NAME
    call vm_run_external_binary
    
    ; Return result
    mov rax, rax
    
    pop rbp
    ret
