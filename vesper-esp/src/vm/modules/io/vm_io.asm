; ============================================================================
; Virtual I/O Subsystem Module
; File operations, network socket abstraction, and device drivers
; for Virtual ESP VM
; ============================================================================

bits 64
section .text

; Include configuration
%include "config/isa_config.asm"
%include "config/vm_config.asm"

; External references
extern vm_memory
extern vm_state_data
extern vm_alloc_heap
extern vm_free_heap
extern vm_push_stack
extern vm_pop_stack

; I/O functions
global vm_init_io
global vm_read_port
global vm_write_port
global vm_file_open
global vm_file_read
global vm_file_write
global vm_file_close
global vm_network_read
global vm_network_write
global vm_network_connect
global vm_network_close
global vm_device_read
global vm_device_write

; I/O port definitions
%define PORT_FILE_OPEN     0x10
%define PORT_FILE_READ     0x11
%define PORT_FILE_WRITE    0x12
%define PORT_FILE_CLOSE    0x13
%define PORT_NET_CONNECT   0x20
%define PORT_NET_READ      0x21
%define PORT_NET_WRITE     0x22
%define PORT_NET_CLOSE     0x23
%define PORT_DEVICE_READ   0x30
%define PORT_DEVICE_WRITE  0x31

; File operation modes
%define FILE_MODE_READ     0x01
%define FILE_MODE_WRITE    0x02
%define FILE_MODE_APPEND   0x04

; Network operation types
%define NET_OP_CONNECT     0x01
%define NET_OP_SEND        0x02
%define NET_OP_RECEIVE     0x03

; ============================================================================
; Initialize I/O Subsystem
; ============================================================================
vm_init_io:
    push rbp
    mov rbp, rsp
    
    ; Initialize file descriptor table
    mov rax, 0
    mov [vm_state_data + vm_state.registers + 16*8], rax  ; fds
    mov [vm_state_data + vm_state.registers + 17*8], rax  ; fd_count
    
    ; Initialize network connections
    mov [vm_state_data + vm_state.registers + 18*8], rax  ; net_connections
    mov [vm_state_data + vm_state.registers + 19*8], rax  ; net_count
    
    ; Initialize device handlers
    call vm_init_device_handlers
    
    pop rbp
    ret

; ============================================================================
; Port I/O Operations
; ============================================================================

; Read from virtual port
vm_read_port:
    push rbp
    mov rbp, rsp
    
    ; Input: RDI = port number
    ; Output: RAX = data read
    
    mov rax, rdi              ; Port number
    
    ; Dispatch based on port
    cmp rax, PORT_FILE_OPEN
    je .handle_file_open
    
    cmp rax, PORT_FILE_READ
    je .handle_file_read
    
    cmp rax, PORT_FILE_WRITE
    je .handle_file_write
    
    cmp rax, PORT_FILE_CLOSE
    je .handle_file_close
    
    cmp rax, PORT_NET_CONNECT
    je .handle_net_connect
    
    cmp rax, PORT_NET_READ
    je .handle_net_read
    
    cmp rax, PORT_NET_WRITE
    je .handle_net_write
    
    cmp rax, PORT_NET_CLOSE
    je .handle_net_close
    
    cmp rax, PORT_DEVICE_READ
    je .handle_device_read
    
    cmp rax, PORT_DEVICE_WRITE
    je .handle_device_write
    
    ; Unknown port - return 0
    xor rax, rax
    jmp .port_read_done
    
.handle_file_open:
    call vm_file_open
    jmp .port_read_done
    
.handle_file_read:
    call vm_file_read
    jmp .port_read_done
    
.handle_file_write:
    call vm_file_write
    jmp .port_read_done
    
.handle_file_close:
    call vm_file_close
    jmp .port_read_done
    
.handle_net_connect:
    call vm_network_connect
    jmp .port_read_done
    
.handle_net_read:
    call vm_network_read
    jmp .port_read_done
    
.handle_net_write:
    call vm_network_write
    jmp .port_read_done
    
.handle_net_close:
    call vm_network_close
    jmp .port_read_done
    
.handle_device_read:
    call vm_device_read
    jmp .port_read_done
    
.handle_device_write:
    call vm_device_write
    jmp .port_read_done
    
.port_read_done:
    pop rbp
    ret

; Write to virtual port
vm_write_port:
    push rbp
    mov rbp, rsp
    
    ; Input: RDI = port number, RSI = data to write
    
    mov rax, rdi              ; Port number
    mov rbx, rsi              ; Data
    
    ; Dispatch based on port
    cmp rax, PORT_FILE_OPEN
    je .handle_file_open_write
    
    cmp rax, PORT_FILE_READ
    je .handle_file_read_write
    
    cmp rax, PORT_FILE_WRITE
    je .handle_file_write_write
    
    cmp rax, PORT_FILE_CLOSE
    je .handle_file_close_write
    
    cmp rax, PORT_NET_CONNECT
    je .handle_net_connect_write
    
    cmp rax, PORT_NET_READ
    je .handle_net_read_write
    
    cmp rax, PORT_NET_WRITE
    je .handle_net_write_write
    
    cmp rax, PORT_NET_CLOSE
    je .handle_net_close_write
    
    cmp rax, PORT_DEVICE_READ
    je .handle_device_read_write
    
    cmp rax, PORT_DEVICE_WRITE
    je .handle_device_write_write
    
    ; Unknown port - ignore
    jmp .port_write_done
    
.handle_file_open_write:
    ; Data format: [filename_ptr:64][mode:8]
    mov rdi, rbx
    shr rbx, 56               ; Extract mode (top 8 bits)
    shl rbx, 56
    shr rbx, 56
    mov rsi, rbx              ; Mode
    call vm_file_open
    jmp .port_write_done
    
.handle_file_read_write:
    ; Data format: [fd:8][buffer_ptr:56]
    mov rax, rbx
    shr rax, 56               ; Extract fd (top 8 bits)
    shl rax, 56
    shr rax, 56
    mov rdi, rax              ; FD
    mov rsi, rbx              ; Buffer pointer
    call vm_file_read
    jmp .port_write_done
    
.handle_file_write_write:
    ; Data format: [fd:8][buffer_ptr:56]
    mov rax, rbx
    shr rax, 56               ; Extract fd (top 8 bits)
    shl rax, 56
    shr rax, 56
    mov rdi, rax              ; FD
    mov rsi, rbx              ; Buffer pointer
    call vm_file_write
    jmp .port_write_done
    
.handle_file_close_write:
    ; Data format: [fd:8][unused:56]
    mov rax, rbx
    shr rax, 56               ; Extract fd (top 8 bits)
    shl rax, 56
    shr rax, 56
    mov rdi, rax              ; FD
    call vm_file_close
    jmp .port_write_done
    
.handle_net_connect_write:
    ; Data format: [ip_ptr:64][port:16][unused:48]
    mov rdi, rbx              ; IP pointer
    shr rbx, 48               ; Extract port (bits 48-63)
    shl rbx, 48
    shr rbx, 48
    mov rsi, rbx              ; Port
    call vm_network_connect
    jmp .port_write_done
    
.handle_net_read_write:
    ; Data format: [conn_id:8][buffer_ptr:56]
    mov rax, rbx
    shr rax, 56               ; Extract conn_id (top 8 bits)
    shl rax, 56
    shr rax, 56
    mov rdi, rax              ; Connection ID
    mov rsi, rbx              ; Buffer pointer
    call vm_network_read
    jmp .port_write_done
    
.handle_net_write_write:
    ; Data format: [conn_id:8][buffer_ptr:56]
    mov rax, rbx
    shr rax, 56               ; Extract conn_id (top 8 bits)
    shl rax, 56
    shr rax, 56
    mov rdi, rax              ; Connection ID
    mov rsi, rbx              ; Buffer pointer
    call vm_network_write
    jmp .port_write_done
    
.handle_net_close_write:
    ; Data format: [conn_id:8][unused:56]
    mov rax, rbx
    shr rax, 56               ; Extract conn_id (top 8 bits)
    shl rax, 56
    shr rax, 56
    mov rdi, rax              ; Connection ID
    call vm_network_close
    jmp .port_write_done
    
.handle_device_read_write:
    ; Data format: [device_id:8][buffer_ptr:56]
    mov rax, rbx
    shr rax, 56               ; Extract device_id (top 8 bits)
    shl rax, 56
    shr rax, 56
    mov rdi, rax              ; Device ID
    mov rsi, rbx              ; Buffer pointer
    call vm_device_read
    jmp .port_write_done
    
.handle_device_write_write:
    ; Data format: [device_id:8][buffer_ptr:56]
    mov rax, rbx
    shr rax, 56               ; Extract device_id (top 8 bits)
    shl rax, 56
    shr rax, 56
    mov rdi, rax              ; Device ID
    mov rsi, rbx              ; Buffer pointer
    call vm_device_write
    jmp .port_write_done
    
.port_write_done:
    pop rbp
    ret

; ============================================================================
; File Operations
; ============================================================================

; Open file
vm_file_open:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    
    ; Input: RDI = filename pointer, RSI = mode
    ; Output: RAX = file descriptor or -1 on error
    
    ; Check if we have available file descriptors
    mov rax, [vm_state_data + vm_state.registers + 17*8]
    cmp rax, MAX_FDS
    jge .file_open_failed
    
    ; Allocate file descriptor
    mov rbx, rax              ; New FD number
    inc rax
    mov [vm_state_data + vm_state.registers + 17*8], rax
    
    ; Store file info
    mov rax, [vm_state_data + vm_state.registers + 16*8]
    add rax, rbx
    shl rax, 3                ; Multiply by 8 (FD entry size)
    mov rcx, rdi              ; Filename pointer
    mov [rax], rcx
    mov rcx, rsi              ; Mode
    mov [rax + 8], rcx
    
    ; Return file descriptor
    mov rax, rbx
    
    pop rcx
    pop rbx
    pop rbp
    ret

.file_open_failed:
    mov rax, -1
    
    pop rcx
    pop rbx
    pop rbp
    ret

; Read from file
vm_file_read:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    
    ; Input: RDI = file descriptor, RSI = buffer pointer
    ; Output: RAX = bytes read or -1 on error
    
    ; Validate file descriptor
    cmp rdi, MAX_FDS
    jge .file_read_failed
    
    ; Check if file is open
    mov rax, [vm_state_data + vm_state.registers + 16*8]
    add rax, rdi
    shl rax, 3
    mov rbx, [rax]
    test rbx, rbx
    jz .file_read_failed
    
    ; For now, return 0 (no data)
    ; In a real implementation, this would interface with the host OS
    xor rax, rax
    
    pop rcx
    pop rbx
    pop rbp
    ret

.file_read_failed:
    mov rax, -1
    
    pop rcx
    pop rbx
    pop rbp
    ret

; Write to file
vm_file_write:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    
    ; Input: RDI = file descriptor, RSI = buffer pointer
    ; Output: RAX = bytes written or -1 on error
    
    ; Validate file descriptor
    cmp rdi, MAX_FDS
    jge .file_write_failed
    
    ; Check if file is open
    mov rax, [vm_state_data + vm_state.registers + 16*8]
    add rax, rdi
    shl rax, 3
    mov rbx, [rax]
    test rbx, rbx
    jz .file_write_failed
    
    ; Check write permission
    mov rbx, [rax + 8]
    test rbx, FILE_MODE_WRITE
    jz .file_write_failed
    
    ; For now, return 0 (no data written)
    ; In a real implementation, this would interface with the host OS
    xor rax, rax
    
    pop rcx
    pop rbx
    pop rbp
    ret

.file_write_failed:
    mov rax, -1
    
    pop rcx
    pop rbx
    pop rbp
    ret

; Close file
vm_file_close:
    push rbp
    mov rbp, rsp
    
    ; Input: RDI = file descriptor
    ; Output: RAX = 0 on success, -1 on error
    
    ; Validate file descriptor
    cmp rdi, MAX_FDS
    jge .file_close_failed
    
    ; Clear file descriptor
    mov rax, [vm_state_data + vm_state.registers + 16*8]
    add rax, rdi
    shl rax, 3
    xor rbx, rbx
    mov [rax], rbx
    mov [rax + 8], rbx
    
    ; Return success
    xor rax, rax
    
    pop rbp
    ret

.file_close_failed:
    mov rax, -1
    
    pop rbp
    ret

; ============================================================================
; Network Operations
; ============================================================================

; Connect to network
vm_network_connect:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    
    ; Input: RDI = IP address pointer, RSI = port
    ; Output: RAX = connection ID or -1 on error
    
    ; Check if we have available connections
    mov rax, [vm_state_data + vm_state.registers + 19*8]
    cmp rax, MAX_CONNECTIONS
    jge .net_connect_failed
    
    ; Allocate connection ID
    mov rbx, rax              ; New connection ID
    inc rax
    mov [vm_state_data + vm_state.registers + 19*8], rax
    
    ; Store connection info
    mov rax, [vm_state_data + vm_state.registers + 18*8]
    add rax, rbx
    shl rax, 4                ; Multiply by 16 (connection entry size)
    mov rcx, rdi              ; IP address pointer
    mov [rax], rcx
    mov rcx, rsi              ; Port
    mov [rax + 8], rcx
    
    ; Return connection ID
    mov rax, rbx
    
    pop rcx
    pop rbx
    pop rbp
    ret

.net_connect_failed:
    mov rax, -1
    
    pop rcx
    pop rbx
    pop rbp
    ret

; Read from network
vm_network_read:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    
    ; Input: RDI = connection ID, RSI = buffer pointer
    ; Output: RAX = bytes read or -1 on error
    
    ; Validate connection ID
    cmp rdi, MAX_CONNECTIONS
    jge .net_read_failed
    
    ; Check if connection is open
    mov rax, [vm_state_data + vm_state.registers + 18*8]
    add rax, rdi
    shl rax, 4
    mov rbx, [rax]
    test rbx, rbx
    jz .net_read_failed
    
    ; For now, return 0 (no data)
    ; In a real implementation, this would interface with the host OS
    xor rax, rax
    
    pop rcx
    pop rbx
    pop rbp
    ret

.net_read_failed:
    mov rax, -1
    
    pop rcx
    pop rbx
    pop rbp
    ret

; Write to network
vm_network_write:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    
    ; Input: RDI = connection ID, RSI = buffer pointer
    ; Output: RAX = bytes written or -1 on error
    
    ; Validate connection ID
    cmp rdi, MAX_CONNECTIONS
    jge .net_write_failed
    
    ; Check if connection is open
    mov rax, [vm_state_data + vm_state.registers + 18*8]
    add rax, rdi
    shl rax, 4
    mov rbx, [rax]
    test rbx, rbx
    jz .net_write_failed
    
    ; For now, return 0 (no data written)
    ; In a real implementation, this would interface with the host OS
    xor rax, rax
    
    pop rcx
    pop rbx
    pop rbp
    ret

.net_write_failed:
    mov rax, -1
    
    pop rcx
    pop rbx
    pop rbp
    ret

; Close network connection
vm_network_close:
    push rbp
    mov rbp, rsp
    
    ; Input: RDI = connection ID
    ; Output: RAX = 0 on success, -1 on error
    
    ; Validate connection ID
    cmp rdi, MAX_CONNECTIONS
    jge .net_close_failed
    
    ; Clear connection
    mov rax, [vm_state_data + vm_state.registers + 18*8]
    add rax, rdi
    shl rax, 4
    xor rbx, rbx
    mov [rax], rbx
    mov [rax + 8], rbx
    
    ; Return success
    xor rax, rax
    
    pop rbp
    ret

.net_close_failed:
    mov rax, -1
    
    pop rbp
    ret

; ============================================================================
; Device Operations
; ============================================================================

; Initialize device handlers
vm_init_device_handlers:
    push rbp
    mov rbp, rsp
    
    ; Initialize device table
    mov rax, 0
    mov [vm_state_data + vm_state.registers + 20*8], rax  ; devices
    
    pop rbp
    ret

; Read from device
vm_device_read:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    
    ; Input: RDI = device ID, RSI = buffer pointer
    ; Output: RAX = bytes read or -1 on error
    
    ; Validate device ID
    cmp rdi, MAX_DEVICES
    jge .device_read_failed
    
    ; Check if device is registered
    mov rax, [vm_state_data + vm_state.registers + 20*8]
    add rax, rdi
    shl rax, 3
    mov rbx, [rax]
    test rbx, rbx
    jz .device_read_failed
    
    ; For now, return 0 (no data)
    ; In a real implementation, this would interface with actual devices
    xor rax, rax
    
    pop rcx
    pop rbx
    pop rbp
    ret

.device_read_failed:
    mov rax, -1
    
    pop rcx
    pop rbx
    pop rbp
    ret

; Write to device
vm_device_write:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    
    ; Input: RDI = device ID, RSI = buffer pointer
    ; Output: RAX = bytes written or -1 on error
    
    ; Validate device ID
    cmp rdi, MAX_DEVICES
    jge .device_write_failed
    
    ; Check if device is registered
    mov rax, [vm_state_data + vm_state.registers + 20*8]
    add rax, rdi
    shl rax, 3
    mov rbx, [rax]
    test rbx, rbx
    jz .device_write_failed
    
    ; For now, return 0 (no data written)
    ; In a real implementation, this would interface with actual devices
    xor rax, rax
    
    pop rcx
    pop rbx
    pop rbp
    ret

.device_write_failed:
    mov rax, -1
    
    pop rcx
    pop rbx
    pop rbp
    ret

; ============================================================================
; Data Section
; ============================================================================

section .data
    ; I/O constants
    MAX_FDS equ 16
    MAX_CONNECTIONS equ 8
    MAX_DEVICES equ 4
    
    ; Error messages
    io_error_msg: db "I/O operation failed", 0
    file_not_found_msg: db "File not found", 0
    network_error_msg: db "Network error", 0

; ============================================================================
; External references
; ============================================================================

; VM state data (from vm_state module)
extern vm_state_data
extern vm_memory
extern vm_alloc_heap
extern vm_free_heap
extern vm_push_stack
extern vm_pop_stack
