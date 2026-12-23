; Virtual ESP g-socket Implementation
; VM-native network operations with complete stealth
; for the Virtual ESP Malware Lab

%ifndef VM_GSOCKET_ASM
%define VM_GSOCKET_ASM

; External references (64-bit modular build)
; Previously this file %included the kernel and I/O modules directly, which
; duplicated their code/data in every consumer and broke the modular link.
extern vm_init_io                       ; I/O subsystem init (vm_io.asm)
extern vm_alloc_heap                    ; Heap allocation (vm_memory.asm)
extern vm_free_heap                     ; Heap free (vm_memory.asm)

; g-socket constants
MAX_GSOCKETS        equ 16            ; Maximum concurrent g-sockets
GSOCKET_BUFFER_SIZE equ 8192          ; 8KB buffer per socket
GSOCKET_TIMEOUT     equ 30000         ; 30 second timeout

; g-socket states
GSOCK_CLOSED        equ 0             ; Socket closed
GSOCK_CONNECTING    equ 1             ; Connecting
GSOCK_CONNECTED     equ 2             ; Connected
GSOCK_LISTENING     equ 3             ; Listening for connections
GSOCK_ERROR         equ 4             ; Error state

; g-socket types
GSOCK_TCP           equ 1             ; TCP socket
GSOCK_UDP           equ 2             ; UDP socket
GSOCK_HTTP          equ 3             ; HTTP protocol
GSOCK_DNS           equ 4             ; DNS protocol

; g-socket encryption types
GSOCK_ENC_NONE      equ 0             ; No encryption
GSOCK_ENC_CUSTOM    equ 1             ; Custom XOR encryption
GSOCK_ENC_RC4       equ 2             ; RC4 encryption
GSOCK_ENC_STEGANO   equ 3             ; Steganographic

; g-socket structure (32-bit compatible)
struc gsocket
.id:               resd 1            ; Socket ID (32-bit)
.state:            resd 1            ; Connection state (32-bit)
.type:             resd 1            ; Socket type (32-bit)
.encryption:       resd 1            ; Encryption type (32-bit)
.key:              resd 1            ; Encryption key (32-bit)
.local_ip:         resd 1            ; Local IP (32-bit)
.local_port:       resd 1            ; Local port (32-bit)
.remote_ip:        resd 1            ; Remote IP (32-bit)
.remote_port:      resd 1            ; Remote port (32-bit)
.buffer:           resb GSOCKET_BUFFER_SIZE  ; Data buffer
.buffer_size:      resd 1            ; Current buffer size (32-bit)
.buffer_pos:       resd 1            ; Current buffer position (32-bit)
.last_activity:     resd 1            ; Last activity timestamp (32-bit)
.retry_count:      resd 1            ; Connection retry count (32-bit)
.next:             resd 1            ; Next socket in list (32-bit pointer)
endstruc

; g-socket management data
section .data

; g-socket array (32-bit pointers)
gsocket_array:
    times MAX_GSOCKETS dd 0           ; Array of gsocket pointers

; g-socket statistics (32-bit counters)
gsocket_stats:
    dd 0                              ; Total connections
    dd 0                              ; Active connections
    dd 0                              ; Failed connections
    dd 0                              ; Bytes sent
    dd 0                              ; Bytes received
    dd 0                              ; Encrypted packets

; Current g-socket ID counter (32-bit)
gsocket_counter:
    dd 1                              ; Start from 1

; Local tick counter (the kernel owns authoritative ticks in full OS builds;
; only defined when the kernel is not included, so this module also links
; standalone in the modular build)
%ifndef VM_KERNEL_ASM
system_ticks:
    dq 0
%endif

section .text

; Initialize g-socket system
; Input: None
; Output: None
vm_gsocket_init:
    push rbp
    mov rbp, rsp
    push rax
    push rcx
    push rdi
    
    ; Clear g-socket array (32-bit)
    mov ecx, MAX_GSOCKETS
    mov edi, gsocket_array
    xor eax, eax
    rep stosd
    
    ; Clear statistics (32-bit)
    mov ecx, 6
    mov edi, gsocket_stats
    rep stosd
    
    ; Set initial counter (32-bit)
    mov dword [gsocket_counter], 1
    
    ; Initialize underlying I/O
    call vm_init_io
    
    mov eax, 1                          ; Success
    
    pop rdi
    pop rcx
    pop rax
    pop rbp
    ret

; Create g-socket
; Input: EAX = socket type, EBX = encryption type
; Output: EAX = g-socket ID or 0 on failure
vm_gsocket_create:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi

    ; Save input arguments (register calling convention)
    mov r8d, eax                        ; Socket type
    mov r9d, ebx                        ; Encryption type

    ; Find empty slot (32-bit)
    xor ecx, ecx
.find_slot:
    cmp ecx, MAX_GSOCKETS
    jge .no_slots
    
    mov eax, [gsocket_array + ecx*4]
    test eax, eax
    jz .found_slot
    
    inc ecx
    jmp .find_slot
    
.found_slot:
    mov r10d, ecx                       ; Save slot index across allocation

    ; Allocate g-socket structure
    mov rbx, gsocket_size
    call gsock_heap_alloc
    test rax, rax
    jz .alloc_failed

    mov rdi, rax                        ; g-socket pointer
    
    ; Initialize g-socket (32-bit)
    mov [edi + gsocket.id], ecx         ; Use slot index as ID
    mov dword [edi + gsocket.state], GSOCK_CLOSED
    mov [edi + gsocket.type], r8d       ; Socket type (saved at entry)
    mov [edi + gsocket.encryption], r9d ; Encryption type (saved at entry)
    mov dword [edi + gsocket.key], 0xDEADBEEF ; Default key
    mov dword [edi + gsocket.local_ip], 0
    mov dword [edi + gsocket.local_port], 0
    mov dword [edi + gsocket.remote_ip], 0
    mov dword [edi + gsocket.remote_port], 0
    mov dword [edi + gsocket.buffer_size], 0
    mov dword [edi + gsocket.buffer_pos], 0
    mov dword [edi + gsocket.last_activity], 0
    mov dword [edi + gsocket.retry_count], 0
    mov dword [edi + gsocket.next], 0
    
    ; Clear buffer
    mov ecx, GSOCKET_BUFFER_SIZE
    mov esi, edi
    add esi, gsocket.buffer
    xor eax, eax
    rep stosb
    
    ; Add to array
    mov [gsocket_array + r10*4], edi

    ; Update statistics
    inc dword [gsocket_stats + 4]       ; Active connections

    ; Return g-socket ID
    mov eax, r10d
    
.cleanup:
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret
    
.no_slots:
.alloc_failed:
    xor eax, eax                        ; Return 0 on failure
    jmp .cleanup

; Connect g-socket
; Input: EAX = g-socket ID, EBX = remote IP, ECX = remote port
; Output: EAX = 0 on success, error code on failure
vm_gsocket_connect:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi

    ; Save input arguments (register calling convention)
    mov r8d, ebx                        ; Remote IP
    mov r9d, ecx                        ; Remote port

    ; Get g-socket (32-bit addressing)
    cmp eax, MAX_GSOCKETS
    jae .invalid_socket

    mov ebx, [gsocket_array + eax*4]
    test ebx, ebx
    jz .invalid_socket

    ; Update state to connecting
    mov [ebx + gsocket.state], dword GSOCK_CONNECTING

    ; Set remote address
    mov [ebx + gsocket.remote_ip], r8d
    mov [ebx + gsocket.remote_port], r9d
    
    ; Generate local port
    call vm_get_random_port
    mov [ebx + gsocket.local_port], eax
    
    ; Attempt connection based on type
    mov eax, [ebx + gsocket.type]
    cmp eax, GSOCK_TCP
    je .tcp_connect
    cmp eax, GSOCK_UDP
    je .udp_connect
    cmp eax, GSOCK_HTTP
    je .http_connect
    cmp eax, GSOCK_DNS
    je .dns_connect
    
    mov eax, -1                         ; Unknown socket type
    jmp .connect_done
    
.tcp_connect:
    call vm_gsocket_tcp_connect
    jmp .connect_done
    
.udp_connect:
    call vm_gsocket_udp_connect
    jmp .connect_done
    
.http_connect:
    call vm_gsocket_http_connect
    jmp .connect_done
    
.dns_connect:
    call vm_gsocket_dns_connect
    jmp .connect_done
    
.connect_done:
    ; Update last activity
    call vm_get_system_time
    mov [ebx + gsocket.last_activity], eax
    
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret
    
.invalid_socket:
    mov eax, -2                         ; Invalid socket
    jmp .connect_done

; Send data through g-socket
; Input: EAX = g-socket ID, EBX = data pointer, ECX = data size
; Output: EAX = bytes sent or error code
vm_gsocket_send:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi

    ; Save input arguments (register calling convention)
    mov r8, rbx                         ; Data pointer
    mov r9d, ecx                        ; Data size

    ; Get g-socket (32-bit addressing)
    cmp eax, MAX_GSOCKETS
    jae .invalid_socket
    
    mov ebx, [gsocket_array + eax*4]
    test ebx, ebx
    jz .invalid_socket
    
    ; Check if connected
    mov eax, [ebx + gsocket.state]
    cmp eax, GSOCK_CONNECTED
    jne .not_connected
    
    ; Encrypt data if needed
    mov eax, [ebx + gsocket.encryption]
    cmp eax, GSOCK_ENC_NONE
    je .send_unencrypted
    
    ; Encrypt the data
    mov rsi, r8                       ; Data pointer (saved at entry)
    mov ecx, r9d                      ; Data size (saved at entry)
    mov eax, [ebx + gsocket.key]      ; Encryption key
    call vm_gsocket_encrypt_data
    
.send_unencrypted:
    ; Send through underlying I/O (register calling convention)
    mov eax, [ebx + gsocket.remote_ip]
    mov edx, [ebx + gsocket.remote_port]
    mov rsi, r8                       ; Data pointer (now encrypted if needed)
    mov ecx, r9d                      ; Data size
    call vm_socket_send
    
    test eax, eax
    jl .send_failed
    
    ; Update statistics
    add [gsocket_stats + 16], eax      ; Bytes sent
    inc dword [gsocket_stats + 20]     ; Encrypted packets (if encrypted)
    
    ; Update last activity
    call vm_get_system_time
    mov [ebx + gsocket.last_activity], eax
    
    jmp .send_done
    
.send_failed:
.not_connected:
.invalid_socket:
    mov eax, -1
    
.send_done:
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret

; Receive data from g-socket
; Input: EAX = g-socket ID, EBX = buffer pointer, ECX = buffer size
; Output: EAX = bytes received or error code
vm_gsocket_recv:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi

    ; Save input arguments (register calling convention)
    mov r8, rbx                         ; Buffer pointer
    mov r9d, ecx                        ; Buffer size

    ; Get g-socket (32-bit addressing)
    cmp eax, MAX_GSOCKETS
    jae .invalid_socket
    
    mov ebx, [gsocket_array + eax*4]
    test ebx, ebx
    jz .invalid_socket
    
    ; Check if connected
    mov eax, [ebx + gsocket.state]
    cmp eax, GSOCK_CONNECTED
    jne .not_connected
    
    ; Receive through underlying I/O (register calling convention)
    mov eax, [ebx + gsocket.remote_ip]
    mov edx, [ebx + gsocket.remote_port]
    mov rsi, r8                       ; Buffer pointer (saved at entry)
    mov ecx, r9d                      ; Buffer size (saved at entry)
    call vm_socket_recv
    
    test eax, eax
    jl .recv_failed
    
    mov edx, eax                      ; Save bytes received
    
    ; Decrypt data if needed
    mov eax, [ebx + gsocket.encryption]
    cmp eax, GSOCK_ENC_NONE
    je .recv_done
    
    ; Decrypt the data
    mov rsi, r8                       ; Buffer pointer (saved at entry)
    mov ecx, edx                      ; Bytes received
    mov eax, [ebx + gsocket.key]      ; Encryption key
    call vm_gsocket_decrypt_data
    
.recv_done:
    ; Update statistics
    add [gsocket_stats + 20], eax      ; Bytes received
    
    ; Update last activity
    call vm_get_system_time
    mov [ebx + gsocket.last_activity], eax
    
    jmp .recv_cleanup
    
.recv_failed:
.not_connected:
.invalid_socket:
    mov eax, -1
    
.recv_cleanup:
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret

; Bind g-socket to address
; Input: EAX = g-socket ID, EBX = IP address, ECX = port
; Output: EAX = 0 on success, error code on failure
vm_gsocket_bind:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx

    ; Save input arguments (register calling convention)
    mov r8d, ebx                        ; IP address
    mov r9d, ecx                        ; Port

    ; Get g-socket (32-bit addressing)
    cmp eax, MAX_GSOCKETS
    jae .bind_invalid_socket

    mov ebx, [gsocket_array + eax*4]
    test ebx, ebx
    jz .bind_invalid_socket

    ; Set local address
    mov [ebx + gsocket.local_ip], r8d
    mov [ebx + gsocket.local_port], r9d
    
    ; Update state
    mov [ebx + gsocket.state], dword GSOCK_LISTENING
    
    xor eax, eax                      ; Success
    
.bind_cleanup:
    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret
    
.bind_invalid_socket:
    mov eax, -2                       ; Invalid socket
    jmp .bind_cleanup

; Listen for connections
; Input: EAX = g-socket ID, EBX = backlog
; Output: EAX = 0 on success, error code on failure
vm_gsocket_listen:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx
    
    ; Get g-socket (32-bit addressing)
    cmp eax, MAX_GSOCKETS
    jae .listen_invalid_socket
    
    mov ebx, [gsocket_array + eax*4]
    test ebx, ebx
    jz .listen_invalid_socket
    
    ; Check if socket is bound
    mov eax, [ebx + gsocket.local_port]
    test eax, eax
    jz .not_bound
    
    ; Set state to listening
    mov [ebx + gsocket.state], dword GSOCK_LISTENING
    
    xor eax, eax                      ; Success
    
.listen_cleanup:
    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret
    
.not_bound:
.listen_invalid_socket:
    mov eax, -3                       ; Not bound or invalid
    jmp .listen_cleanup

; Accept connection
; Input: EAX = g-socket ID, EBX = timeout
; Output: EAX = client IP on success, error code on failure
vm_gsocket_accept:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    
    ; Get g-socket (32-bit addressing)
    cmp eax, MAX_GSOCKETS
    jae .accept_invalid_socket
    
    mov ebx, [gsocket_array + eax*4]
    test ebx, ebx
    jz .accept_invalid_socket
    
    ; Check if listening
    mov eax, [ebx + gsocket.state]
    cmp eax, GSOCK_LISTENING
    jne .not_listening
    
    ; In real implementation, would:
    ; 1. Wait for incoming connection
    ; 2. Accept the connection
    ; 3. Return client IP address
    ; 4. Create new g-socket for client
    
    ; For demo, simulate connection from 192.168.1.100
    mov eax, 0xC0A80164             ; 192.168.1.100
    
    jmp .accept_done
    
.not_listening:
.accept_invalid_socket:
    mov eax, -4                       ; Not listening or invalid
    
.accept_done:
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret

; Close g-socket
; Input: EAX = g-socket ID
; Output: None
vm_gsocket_close:
    push rbp
    mov rbp, rsp
    push rbx

    mov r8d, eax                        ; Save socket ID

    ; Get g-socket (32-bit addressing)
    cmp eax, MAX_GSOCKETS
    jae .invalid_socket
    
    mov ebx, [gsocket_array + eax*4]
    test ebx, ebx
    jz .invalid_socket
    
    ; Set state to closed
    mov [ebx + gsocket.state], dword GSOCK_CLOSED
    
    ; Clear buffer
    mov ecx, GSOCKET_BUFFER_SIZE
    mov edi, ebx
    add edi, gsocket.buffer
    xor eax, eax
    rep stosb
    
    ; Free g-socket structure
    push rbx
    call gsock_heap_free
    add rsp, 8
    
    ; Clear array entry (32-bit)
    mov [gsocket_array + r8*4], dword 0

    ; Update statistics
    dec dword [gsocket_stats + 4]     ; Active connections
    
.invalid_socket:
    pop rbx
    pop rbp
    ret

; g-socket encryption/decryption
; Input: ESI = data buffer, ECX = size, EAX = key
; Output: None (encrypts in place)
vm_gsocket_encrypt_data:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    
    ; Register calling convention: RSI = data buffer, ECX = size, EAX = key
    mov rdi, rsi                      ; Encrypt in place
    mov ebx, eax                      ; Key
    
.encrypt_loop:
    cmp ecx, 0
    jle .encrypt_done
    
    lodsb                             ; Load byte
    xor al, bl                        ; XOR with key (low byte)
    ror bl, 1                         ; Rotate key for next byte
    stosb                             ; Store encrypted byte
    
    dec ecx
    jmp .encrypt_loop
    
.encrypt_done:
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret

; Decrypt data (same as encrypt for XOR)
vm_gsocket_decrypt_data:
    call vm_gsocket_encrypt_data
    ret

; TCP connection implementation
vm_gsocket_tcp_connect:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx
    
    ; Set state to connected (simplified)
    mov ebx, [rbp + 16]                ; g-socket pointer
    mov [ebx + gsocket.state], dword GSOCK_CONNECTED
    
    ; In real implementation, would:
    ; 1. Create TCP socket
    ; 2. Bind to local port
    ; 3. Connect to remote
    ; 4. Handle SYN/ACK handshake
    
    xor eax, eax                      ; Success
    
    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret

; UDP connection implementation
vm_gsocket_udp_connect:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx
    
    ; Set state to connected
    mov ebx, [rbp + 16]                ; g-socket pointer
    mov [ebx + gsocket.state], dword GSOCK_CONNECTED
    
    ; In real implementation, would:
    ; 1. Create UDP socket
    ; 2. Bind to local port
    ; 3. Set remote endpoint
    
    xor eax, eax                      ; Success
    
    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret

; HTTP connection implementation
vm_gsocket_http_connect:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx
    
    ; Set state to connected
    mov ebx, [rbp + 16]                ; g-socket pointer
    mov [ebx + gsocket.state], dword GSOCK_CONNECTED
    
    ; In real implementation, would:
    ; 1. Establish TCP connection
    ; 2. Send HTTP GET/POST request
    ; 3. Handle HTTP response
    
    xor eax, eax                      ; Success
    
    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret

; DNS connection implementation
vm_gsocket_dns_connect:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx
    
    ; Set state to connected
    mov ebx, [rbp + 16]                ; g-socket pointer
    mov [ebx + gsocket.state], dword GSOCK_CONNECTED
    
    ; In real implementation, would:
    ; 1. Connect to DNS server (port 53)
    ; 2. Send DNS query
    ; 3. Parse DNS response
    
    xor eax, eax                      ; Success
    
    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret

; Helper functions
vm_get_random_port:
    ; Generate pseudo-random local port
    mov eax, [system_ticks]
    xor eax, 0x12345678
    and eax, 0xFFFF
    cmp eax, 1024
    jl vm_get_random_port             ; Avoid well-known ports
    ret

vm_get_system_time:
    ; Get current system time in ticks
    mov eax, [system_ticks]
    ret

; -----------------------------------------------------------------------------
; Compatibility wrappers: kernel-style RBX convention -> VM memory module
; (vm_alloc_heap takes RSI = size and returns RAX = virtual address)
; -----------------------------------------------------------------------------
gsock_heap_alloc:
    ; Input: RBX = size in bytes
    ; Output: RAX = virtual address or 0 on failure
    mov rsi, rbx
    call vm_alloc_heap
    ret

gsock_heap_free:
    ; Input: pointer on stack (ignored by the simple allocator)
    call vm_free_heap
    ret

; -----------------------------------------------------------------------------
; Simulated host socket layer (stealth stub)
; All traffic stays inside the VM address space, invisible to host security
; software. A full implementation would bridge to host syscalls here.
; Input: EAX = remote IP, EDX = remote port, RSI = data buffer, ECX = size
; Output: EAX = bytes transferred (simulated success)
; -----------------------------------------------------------------------------
vm_socket_send:
    mov eax, ecx                        ; Report full size sent
    ret

vm_socket_recv:
    mov eax, ecx                        ; Report full size received
    ret

; Calculate sizes
gsocket_struct_size equ $ - vm_gsocket_init

%endif ; VM_GSOCKET_ASM
