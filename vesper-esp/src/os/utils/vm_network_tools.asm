; Virtual ESP Network Diagnostic Utilities
; Network diagnostics running inside the VM (stealth by design)
; for the Virtual ESP Malware Lab

%ifndef VM_NETWORK_TOOLS_ASM
%define VM_NETWORK_TOOLS_ASM

; Port scan types
SCAN_TCP_CONNECT      equ 1             ; TCP connect() scan
SCAN_TCP_SYN          equ 2             ; TCP SYN (half-open) scan
SCAN_UDP              equ 3             ; UDP scan

extern vm_print_string
extern vm_print_formatted

section .data

MSG_NET_TOOLS_INIT    db "Network diagnostic tools initialized", 10, 0
MSG_NET_PING_SWEEP    db "Ping Sweep: scanning %d host(s) on 192.168.1.0/24", 10, 0
MSG_NET_PING_RESULT   db "  192.168.1.%d: host unreachable (simulated)", 10, 0
MSG_NET_PORT_SCAN     db "Port Scan: target 0x%08X, %d port(s)", 10, 0
MSG_NET_PORT_CLOSED   db "  Port %d: closed (simulated)", 10, 0
MSG_NET_MONITOR       db "Network Monitor: watching VM socket table", 10, 0

section .text

; -----------------------------------------------------------------------------
; Initialize network diagnostic tools
; Input: None
; Output: EAX = 1 on success
; -----------------------------------------------------------------------------
vm_network_tools_init:
    push rbp
    mov rbp, rsp

    push dword MSG_NET_TOOLS_INIT
    call vm_print_string
    add rsp, 8

    mov eax, 1                          ; Success
    pop rbp
    ret

; -----------------------------------------------------------------------------
; Simulated ping sweep of the lab subnet
; Input: EAX = number of hosts to probe
; Output: EAX = 1 on success
; -----------------------------------------------------------------------------
vm_network_ping_sweep:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx

    mov ebx, eax                        ; Host count
    cmp ebx, 254
    jle .count_ok
    mov ebx, 254                        ; Clamp to subnet size
.count_ok:

    push rbx                            ; Host count
    push dword MSG_NET_PING_SWEEP
    call vm_print_formatted
    add rsp, 16

    xor ecx, ecx                        ; Host index
.sweep_loop:
    cmp ecx, ebx
    jge .sweep_done

    ; Report host status (simulated)
    lea eax, [ecx + 1]
    push rax                            ; Host octet
    push dword MSG_NET_PING_RESULT
    call vm_print_formatted
    add rsp, 16

    inc ecx
    jmp .sweep_loop

.sweep_done:
    mov eax, 1                          ; Success

    pop rcx
    pop rbx
    pop rbp
    ret

; -----------------------------------------------------------------------------
; Simulated port scan against a target IP
; Input: EAX = target IP, EBX = start port, ECX = end port, EDX = scan type
; Output: EAX = 1 on success
; -----------------------------------------------------------------------------
vm_network_port_scan:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx

    mov edx, eax                        ; Target IP

    ; Compute port count from range (default to 1 on bad range)
    mov eax, ecx
    sub eax, ebx
    inc eax
    cmp eax, 0
    jg .range_ok
    mov eax, 1
.range_ok:

    push rax                            ; Port count
    push rdx                            ; Target IP
    push dword MSG_NET_PORT_SCAN
    call vm_print_formatted
    add rsp, 24

    xor ecx, ecx                        ; Port index
.scan_loop:
    cmp ecx, eax
    jge .scan_done

    ; Report port status (simulated)
    lea edx, [ecx + ebx]                ; Current port number
    push rdx                            ; Port number
    push dword MSG_NET_PORT_CLOSED
    call vm_print_formatted
    add rsp, 16

    inc ecx
    jmp .scan_loop

.scan_done:
    mov eax, 1                          ; Success

    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret

; -----------------------------------------------------------------------------
; Monitor VM network activity
; Input: None
; Output: EAX = 1 on success
; -----------------------------------------------------------------------------
vm_network_monitor:
    push rbp
    mov rbp, rsp

    push dword MSG_NET_MONITOR
    call vm_print_string
    add rsp, 8

    mov eax, 1                          ; Success
    pop rbp
    ret

%endif ; VM_NETWORK_TOOLS_ASM
