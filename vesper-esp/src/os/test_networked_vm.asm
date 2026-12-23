; Virtual ESP Networked VM Test Program
; Allows VM to run as server and accept connections from other PCs
; for the Virtual ESP Malware Lab

%ifndef TEST_NETWORKED_VM_ASM
%define TEST_NETWORKED_VM_ASM

; Include all necessary components
%include "kernel/vm_kernel.asm"
%include "kernel/vm_process.asm"
%include "kernel/vm_interrupts.asm"
%include "utils/vm_memory_tools.asm"
%include "utils/vm_process_tools.asm"
%include "utils/vm_network_tools.asm"
%include "utils/vm_file_tools.asm"
%include "network/vm_gsocket.asm"
%include "tools/vm_modular_toolkit.asm"

section .data

; Network configuration
server_ip         dd 0x00000000       ; 0.0.0.0 (listen on all interfaces)
server_port       dd 8080              ; Default port
client_timeout    dd 30000             ; 30 second client timeout

; Test program information
test_program_name db "Networked VM Server", 0
test_version      db "Phase 4 - Networked", 0

; Network messages
msg_server_start  db "=== Virtual ESP Networked VM Server ===", 10, 0
msg_server_ip     db "Server listening on 0.0.0.0:%d", 10, 0
msg_client_connect db "Client connected from %d.%d.%d.%d", 10, 0
msg_client_disconnect db "Client disconnected", 10, 0
msg_server_stop   db "Server stopped", 10, 0

; Command messages
msg_welcome       db "Welcome to Virtual ESP VM Server", 10, 0
msg_commands      db "Available commands:", 10, \
                  "  1. mem - Memory analysis", 10, \
                  "  2. proc - Process listing", 10, \
                  "  3. net - Network tools", 10, \
                  "  4. file - File tools", 10, \
                  "  5. tools - List loaded tools", 10, \
                  "  6. exec - Execute tool", 10, \
                  "  7. quit - Disconnect", 10, 0
msg_prompt        db "> ", 0
msg_unknown_cmd   db "Unknown command. Type 'help' for available commands.", 10, 0

; Command strings
cmd_mem           db "mem", 0
cmd_proc          db "proc", 0
cmd_net           db "net", 0
cmd_file          db "file", 0
cmd_tools         db "tools", 0
cmd_exec          db "exec", 0
cmd_quit          db "quit", 0
cmd_help          db "help", 0

section .bss

; Client connection state
client_socket     resd 1               ; Active client g-socket
client_connected  resd 1               ; Connection flag
client_ip         resd 1               ; Client IP address

section .text

; Main networked VM server entry point
; Input: None
; Output: None
test_networked_vm_main:
    push rbp
    mov rbp, rsp
    push rax
    push rbx
    push rcx
    push rdx
    
    ; Print server header
    push dword msg_server_start
    call vm_print_string
    add rsp, 8
    
    ; Initialize OS kernel
    call vm_kernel_init
    call vm_process_init
    call vm_interrupt_init
    
    ; Initialize g-socket system
    call vm_gsocket_init
    
    ; Initialize modular toolkit
    call vm_modular_toolkit_init
    
    ; Load some tools for testing
    mov eax, TOOL_ID_CREDENTIAL_DUMPER
    call vm_load_tool
    
    mov eax, TOOL_ID_NETWORK_SCANNER
    call vm_load_tool
    
    mov eax, TOOL_ID_MEMORY_ANALYZER
    call vm_load_tool
    
    ; Print server startup message
    mov eax, [server_port]
    push rax
    push dword msg_server_ip
    call vm_print_formatted
    add rsp, 16
    
    ; Start network server
    call start_network_server
    
    pop rdx
    pop rcx
    pop rbx
    pop rax
    pop rbp
    ret

; Start network server and accept connections
; Input: None
; Output: None
start_network_server:
    push rbp
    mov rbp, rsp
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    
    ; Create server g-socket
    mov eax, GSOCK_TCP
    mov ebx, GSOCK_ENC_NONE
    call vm_gsocket_create
    
    test eax, eax
    jle .server_failed
    
    mov [client_socket], eax
    
    ; Bind to server address
    mov eax, [client_socket]
    mov ebx, [server_ip]
    mov ecx, [server_port]
    push rcx
    push rbx
    push rax
    call vm_gsocket_bind
    add rsp, 24
    
    test eax, eax
    jl .bind_failed
    
    ; Listen for connections
    mov eax, [client_socket]
    mov ebx, 5                        ; Backlog
    push rbx
    push rax
    call vm_gsocket_listen
    add rsp, 16
    
    test eax, eax
    jl .listen_failed
    
    ; Main server loop
.server_loop:
    ; Accept client connection
    mov eax, [client_socket]          ; g-socket ID
    mov ebx, [client_timeout]         ; Timeout
    call vm_gsocket_accept
    
    test eax, eax
    jl .accept_failed
    
    ; Client connected
    mov [client_connected], dword 1
    mov [client_ip], eax
    
    ; Print connection message
    mov eax, [client_ip]
    push rax
    push dword msg_client_connect
    call vm_print_formatted
    add rsp, 16
    
    ; Send welcome message
    push dword msg_welcome
    call vm_print_string
    add rsp, 8
    
    ; Send command list
    push dword msg_commands
    call vm_print_string
    add rsp, 8
    
    ; Handle client session
    call handle_client_session
    
    ; Client disconnected
    mov [client_connected], dword 0
    push dword msg_client_disconnect
    call vm_print_string
    add rsp, 8
    
    jmp .server_loop
    
.server_cleanup:
    ; Close server socket
    mov eax, [client_socket]
    push rax
    call vm_gsocket_close
    add rsp, 8
    
    jmp .server_done
    
.server_failed:
.bind_failed:
.listen_failed:
.accept_failed:
    push dword msg_server_stop
    call vm_print_string
    add rsp, 8
    
.server_done:
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    pop rbp
    ret

; Handle client session
; Input: None (uses global client state)
; Output: None
handle_client_session:
    push rbp
    mov rbp, rsp
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    
    ; Command buffer
    sub rsp, 256
    mov edi, esp
    
.command_loop:
    ; Send prompt
    push dword msg_prompt
    call vm_print_string
    add rsp, 8
    
    ; Receive command from client
    mov eax, [client_socket]
    mov ebx, edi                      ; Buffer
    mov ecx, 256                      ; Buffer size
    push rcx
    push rbx
    push rax
    call vm_gsocket_recv
    add rsp, 24
    
    test eax, eax
    jl .client_disconnected
    
    ; Null terminate command
    mov byte [edi + eax], 0
    
    ; Process command
    push rdi                          ; Command string
    call process_client_command
    add rsp, 8
    
    test eax, eax
    jz .command_loop                  ; Continue if not quit
    
    jmp .session_done
    
.client_disconnected:
    mov [client_connected], dword 0
    
.session_done:
    add rsp, 256                      ; Clean up buffer
    
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    pop rbp
    ret

; Process client command
; Input: EAX = command string pointer
; Output: EAX = 1 if quit, 0 otherwise
process_client_command:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    
    mov esi, [rbp + 16]                ; Command string
    
    ; Compare with known commands
    mov edi, cmd_help
    call vm_strcmp
    test eax, eax
    jz .show_help
    
    mov edi, cmd_mem
    call vm_strcmp
    test eax, eax
    jz .cmd_memory
    
    mov edi, cmd_proc
    call vm_strcmp
    test eax, eax
    jz .cmd_process
    
    mov edi, cmd_net
    call vm_strcmp
    test eax, eax
    jz .cmd_network
    
    mov edi, cmd_file
    call vm_strcmp
    test eax, eax
    jz .cmd_file
    
    mov edi, cmd_tools
    call vm_strcmp
    test eax, eax
    jz .cmd_tools
    
    mov edi, cmd_exec
    call vm_strcmp
    test eax, eax
    jz .cmd_exec
    
    mov edi, cmd_quit
    call vm_strcmp
    test eax, eax
    jz .cmd_quit
    
    ; Unknown command
    push dword msg_unknown_cmd
    call vm_print_string
    add rsp, 8
    
    xor eax, eax                      ; Continue session
    jmp .cmd_done
    
.show_help:
    push dword msg_commands
    call vm_print_string
    add rsp, 8
    xor eax, eax
    jmp .cmd_done
    
.cmd_memory:
    call vm_mem_analyze
    xor eax, eax
    jmp .cmd_done
    
.cmd_process:
    call vm_process_list
    xor eax, eax
    jmp .cmd_done
    
.cmd_network:
    call vm_network_monitor
    xor eax, eax
    jmp .cmd_done
    
.cmd_file:
    call vm_dir_list
    xor eax, eax
    jmp .cmd_done
    
.cmd_tools:
    call vm_list_tools
    xor eax, eax
    jmp .cmd_done
    
.cmd_exec:
    ; Execute tool (simplified)
    push dword MSG_TOOL_EXEC_PROMPT
    call vm_print_string
    add rsp, 8
    xor eax, eax
    jmp .cmd_done
    
.cmd_quit:
    mov eax, 1                        ; Quit session
    
.cmd_done:
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    pop rbp
    ret

; String comparison function
; Input: ESI = string1, EDI = string2
; Output: EAX = 0 if equal, non-zero otherwise
vm_strcmp:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx
    
    xor eax, eax
    
.strcmp_loop:
    mov bl, [esi]
    mov cl, [edi]
    
    cmp bl, cl
    jne .strings_differ
    
    test bl, bl
    jz .strings_equal
    
    inc esi
    inc edi
    jmp .strcmp_loop
    
.strings_differ:
    mov eax, 1
    jmp .strcmp_done
    
.strings_equal:
    xor eax, eax
    
.strcmp_done:
    pop rdx
    pop rcx
    pop rbx
    pop rax
    pop rbp
    ret

; Calculate sizes
test_program_size equ $ - test_networked_vm_main

; String constants
MSG_TOOL_EXEC_PROMPT db "Tool execution not implemented in demo", 10, 0

%endif ; TEST_NETWORKED_VM_ASM
