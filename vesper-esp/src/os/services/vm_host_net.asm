; ============================================================================
; Virtual ESP Host Networking Bridge (os/services/vm_host_net.asm)
; Real host TCP primitives for the Virtual ESP Malware Lab's In-Memory
; Services section (see /services at the repo root).
;
; This is the opt-in counterpart to the g-socket stealth stub: where the
; loopback socket simulation keeps all traffic inside the VM address space,
; these routines bridge the SOCKET_BIND/LISTEN/ACCEPT/CLOSE opcodes (and
; host-aware SOCKET_SEND/RECV) to real Linux x86-64 socket syscalls so a
; .vsp program can run a genuine network service whose code and content
; live entirely inside the VM's 64KB memory.
;
; All routines use only caller-saved registers (rax, rcx, r11 are clobbered
; by syscall itself), except vm_host_send_all which preserves rbx/r12-r14.
; Return convention: non-negative value = success (fd / byte count / 0),
; -1 = failure (host errno normalized).
; ============================================================================

bits 64

global vm_host_tcp_open
global vm_host_bind
global vm_host_listen
global vm_host_accept
global vm_host_send_all
global vm_host_recv
global vm_host_close

; Linux x86-64 syscall numbers
%define SYS_SOCKET      41
%define SYS_BIND        49
%define SYS_LISTEN      50
%define SYS_ACCEPT      43
%define SYS_SETSOCKOPT  54
%define SYS_SENDTO      44
%define SYS_RECVFROM    45
%define SYS_CLOSE       3

; Socket constants
%define AF_INET         2
%define SOCK_STREAM     1
%define SOL_SOCKET      1
%define SO_REUSEADDR    2
%define MSG_NOSIGNAL    0x40        ; never raise SIGPIPE on the host process

section .text

; ----------------------------------------------------------------------------
; vm_host_tcp_open - create a real host TCP socket (SO_REUSEADDR, best effort)
; Input:  none
; Output: RAX = host fd, or -1 on failure
; ----------------------------------------------------------------------------
vm_host_tcp_open:
    push rbp
    mov rbp, rsp
    push rbx
    sub rsp, 16                         ; scratch for the setsockopt value

    ; socket(AF_INET, SOCK_STREAM, 0)
    mov rax, SYS_SOCKET
    mov rdi, AF_INET
    mov rsi, SOCK_STREAM
    xor edx, edx
    syscall
    test rax, rax
    js .fail
    mov rbx, rax                        ; fd

    ; setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, 4)
    mov dword [rsp], 1
    mov rdi, rbx
    mov rax, SYS_SETSOCKOPT
    mov rsi, SOL_SOCKET
    mov rdx, SO_REUSEADDR
    mov r10, rsp
    mov r8, 4
    syscall                             ; best effort: result ignored

    mov rax, rbx                        ; return the fd
    jmp .done
.fail:
    mov rax, -1
.done:
    add rsp, 16
    pop rbx
    pop rbp
    ret

; ----------------------------------------------------------------------------
; vm_host_bind - bind a host socket to 0.0.0.0:port (all interfaces, so lab
; machines can browse the service from other VMs)
; Input:  RDI = host fd, RSI = port (host byte order)
; Output: RAX = 0 on success, -1 on failure
; ----------------------------------------------------------------------------
vm_host_bind:
    push rbp
    mov rbp, rsp
    sub rsp, 16                         ; struct sockaddr_in

    mov ax, si                          ; htons(port): swap the low two bytes
    xchg al, ah
    mov word [rsp], AF_INET             ; sin_family
    mov [rsp + 2], ax                   ; sin_port (network byte order)
    mov dword [rsp + 4], 0              ; sin_addr = INADDR_ANY
    mov qword [rsp + 8], 0              ; sin_zero

    mov rax, SYS_BIND
    mov rsi, rsp                        ; &sockaddr_in (fd already in RDI)
    mov rdx, 16
    syscall

    test rax, rax
    jns .done
    mov rax, -1
.done:
    add rsp, 16
    pop rbp
    ret

; ----------------------------------------------------------------------------
; vm_host_listen - mark a bound host socket as passive
; Input:  RDI = host fd, RSI = backlog
; Output: RAX = 0 on success, -1 on failure
; ----------------------------------------------------------------------------
vm_host_listen:
    mov rax, SYS_LISTEN
    syscall
    test rax, rax
    jns .done
    mov rax, -1
.done:
    ret

; ----------------------------------------------------------------------------
; vm_host_accept - accept one incoming connection (BLOCKS the VM until a
; client connects - that is the point of a service)
; Input:  RDI = listening host fd
; Output: RAX = client host fd, or -1 on failure
; ----------------------------------------------------------------------------
vm_host_accept:
    mov rax, SYS_ACCEPT
    xor esi, esi                        ; addr = NULL
    xor edx, edx                        ; addrlen = NULL
    syscall
    test rax, rax
    jns .done
    mov rax, -1
.done:
    ret

; ----------------------------------------------------------------------------
; vm_host_send_all - send the whole buffer, looping over partial writes and
; never raising SIGPIPE (a browser that closes early must not kill the VM)
; Input:  RDI = host fd, RSI = buffer, RDX = length
; Output: RAX = total bytes sent, or -1 on failure
; ----------------------------------------------------------------------------
vm_host_send_all:
    push rbx
    push r12
    push r13
    push r14
    mov rbx, rdi                        ; fd
    mov r12, rsi                        ; cursor
    mov r13, rdx                        ; remaining
    xor r14d, r14d                      ; total sent
.loop:
    test r13, r13
    jz .ok
    mov rax, SYS_SENDTO
    mov rdi, rbx
    mov rsi, r12
    mov rdx, r13
    mov r10, MSG_NOSIGNAL
    xor r8d, r8d                        ; dest addr = NULL (connected socket)
    xor r9d, r9d                        ; addrlen = 0
    syscall
    test rax, rax
    jle .fail                           ; 0 = stall, <0 = error: bail out
    add r12, rax
    sub r13, rax
    add r14, rax
    jmp .loop
.ok:
    mov rax, r14
    jmp .done
.fail:
    mov rax, -1
.done:
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; ----------------------------------------------------------------------------
; vm_host_recv - receive up to max bytes (BLOCKS until data or orderly close)
; Input:  RDI = host fd, RSI = buffer, RDX = max
; Output: RAX = bytes received (0 = peer closed), or -1 on failure
; ----------------------------------------------------------------------------
vm_host_recv:
    mov rax, SYS_RECVFROM
    xor r10d, r10d                      ; flags = 0
    xor r8d, r8d                        ; src addr = NULL
    xor r9d, r9d                        ; addrlen = NULL
    syscall
    test rax, rax
    jns .done
    mov rax, -1
.done:
    ret

; ----------------------------------------------------------------------------
; vm_host_close - close a host socket
; Input:  RDI = host fd
; Output: RAX = 0 on success, -1 on failure
; ----------------------------------------------------------------------------
vm_host_close:
    mov rax, SYS_CLOSE
    syscall
    test rax, rax
    jns .done
    mov rax, -1
.done:
    ret
