; ============================================================================
; Virtual ESP Program Loader
; Loads external .vsp programs into VM memory and executes them
; ============================================================================

bits 64
section .text

; Include configuration
%include "config/isa_config.asm"
%include "config/vm_config.asm"
%include "data/externs.asm"

; External references
extern vm_memory
extern vm_state_data
extern vm_activate_evasion
extern vm_main_loop

; Loader constants
LOADER_BUFFER_SIZE    equ 4096          ; Buffer size for loading
PROGRAM_LOAD_ADDR     equ 0x1000        ; Default load address in VM memory
MAX_PROGRAM_SIZE      equ 61440         ; Maximum program size (64KB - overhead)

; Function declarations
global vm_load_program
global vm_execute_program
global vm_run_external_binary

; ============================================================================
; Load External Program into VM Memory
; ============================================================================
; Input: RDI = filename string pointer
; Output: RAX = 0 on success, error code on failure
; Destroys: RDI, RSI, RDX, RCX, R8, R9, R10, R11
; ============================================================================
vm_load_program:
    push rbp
    mov rbp, rsp
    push rbx
    push r12
    push r13
    push r14
    push r15
    
    ; Initialize loader state
    xor rax, rax
    mov [loader_error], rax
    mov [program_size], rax
    mov [bytes_loaded], rax
    
    ; Open file for reading
    mov rdi, [rbp + 16]                 ; Filename
    call vm_file_open_read
    test rax, rax
    jle .load_failed
    
    mov rbx, rax                        ; Store file handle
    
    ; Allocate memory for program (already in vm_memory)
    mov rdi, PROGRAM_LOAD_ADDR
    mov rsi, MAX_PROGRAM_SIZE
    call vm_clear_memory
    
    ; Read program header
    mov rdi, rbx                        ; File handle
    mov rsi, loader_buffer
    mov rdx, 16                         ; Header size
    call vm_host_file_read
    
    test rax, rax
    jle .read_header_failed
    
    ; Verify VSP file signature
    mov rdi, loader_buffer
    call vm_check_vsp_signature
    test rax, rax
    jz .invalid_signature
    
    ; Get program size from header
    mov rax, [loader_buffer + 8]
    mov [program_size], rax
    
    ; Validate program size
    cmp rax, MAX_PROGRAM_SIZE
    jg .program_too_large
    
    ; Read program data
    mov rdi, rbx                        ; File handle
    mov rsi, vm_memory + PROGRAM_LOAD_ADDR
    mov rdx, [program_size]
    call vm_host_file_read
    
    test rax, rax
    jle .read_program_failed
    
    mov [bytes_loaded], rax
    
    ; Close file
    mov rdi, rbx
    call vm_host_file_close
    
    ; Set program counter to start of loaded program
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, PROGRAM_LOAD_ADDR
    add rax, rbx
    mov [vm_state_data + vm_state.pc], rax
    
    ; Update loader statistics
    mov rax, 1
    mov [loader_error], rax
    
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

.load_failed:
    mov qword [loader_error], -1
    jmp .loader_cleanup

.read_header_failed:
    mov qword [loader_error], -2
    jmp .loader_cleanup

.invalid_signature:
    mov qword [loader_error], -3
    jmp .loader_cleanup

.program_too_large:
    mov qword [loader_error], -4
    jmp .loader_cleanup

.read_program_failed:
    mov qword [loader_error], -5

.loader_cleanup:
    ; Close file if open
    test rbx, rbx
    jle .cleanup_done
    
    mov rdi, rbx
    call vm_host_file_close

.cleanup_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

; ============================================================================
; Execute Loaded Program
; ============================================================================
; Input: None
; Output: RAX = execution result
; Destroys: RDI, RSI, RDX, RCX, R8, R9, R10, R11
; ============================================================================
vm_execute_program:
    push rbp
    mov rbp, rsp
    
    ; Check if program was loaded successfully
    mov rax, [loader_error]
    test rax, rax
    jz .execution_failed
    
    ; Set execution flags
    mov byte [vm_state_data + vm_state.running], 1
    mov qword [vm_state_data + vm_state.cycles], 0
    
    ; Jump to main dispatcher loop
    ; The PC should already be set to the program start
    jmp vm_main_loop
    
.execution_failed:
    mov rax, -1
    pop rbp
    ret

; ============================================================================
; Run External Binary (Combined Load + Execute)
; ============================================================================
; Input: RDI = filename string pointer
; Output: RAX = 0 on success, error code on failure
; Destroys: RDI, RSI, RDX, RCX, R8, R9, R10, R11
; ============================================================================
vm_run_external_binary:
    push rbp
    mov rbp, rsp
    
    ; Load program (vm_load_program takes its filename on the stack:
    ; it reads [rbp+16], so push the argument before the call)
    mov rax, [rbp + 16]                 ; Filename (our own stack arg)
    push rax
    call vm_load_program
    add rsp, 8
    
    test rax, rax
    jle .run_failed
    
    ; Execute program
    call vm_execute_program
    
    test rax, rax
    jle .run_failed
    
    mov rax, 0                          ; Success
    jmp .run_done

.run_failed:
    mov rax, -1                         ; Error

.run_done:
    pop rbp
    ret

; ============================================================================
; Helper Functions
; ============================================================================

; Check VSP file signature
; Input: RDI = header buffer pointer
; Output: RAX = 1 if valid, 0 if invalid
vm_check_vsp_signature:
    push rbx
    push rcx
    
    ; Check "VESP" magic at offset 0
    mov rbx, rdi
    mov eax, [rbx]
    cmp eax, 0x50534556                 ; "VESP" in little-endian
    jne .sig_invalid
    
    ; Check version at offset 4
    mov eax, [rbx + 4]
    cmp eax, 1                          ; Version 1
    jl .sig_invalid
    
    mov rax, 1                          ; Valid signature
    jmp .sig_done
    
.sig_invalid:
    xor rax, rax                        ; Invalid signature
    
.sig_done:
    pop rcx
    pop rbx
    ret

; Clear memory region
; Input: RDI = start offset into vm_memory, RSI = size
vm_clear_memory:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx

    mov rbx, vm_memory
    add rbx, rdi                        ; Calculate actual memory address
    mov rcx, rsi                        ; Size
    xor rax, rax                        ; Clear value

    ; Clear memory (rep stosb writes AL to [RDI] - point it at the
    ; computed destination first, otherwise we wipe host memory)
    mov rdi, rbx
    rep stosb
    
    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret

; External function references
; (host-backed raw-fd I/O; vm_io.asm's vm_file_read/vm_file_close are
; VM-fd-table stubs that return no data and must not be used here)
extern vm_file_open_read
extern vm_host_file_read
extern vm_host_file_close

; ============================================================================
; Data Section
; ============================================================================

section .data
    ; Loader state variables
    loader_error:       dq 0            ; Error code
    program_size:       dq 0            ; Loaded program size
    bytes_loaded:       dq 0            ; Bytes actually loaded

section .bss
    ; Loader buffer for reading file headers
    loader_buffer:      resb LOADER_BUFFER_SIZE

; ============================================================================
; External references
; ============================================================================

; VM state and memory
extern vm_state_data
extern vm_memory
