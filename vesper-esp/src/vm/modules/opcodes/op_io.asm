; ============================================================================
; Virtual ESP I/O Operations Module
; Port I/O and loopback network instructions for the Virtual ESP VM
; ============================================================================
;
; Native virtual port map (implemented by the handlers below; the legacy
; vm_io.asm port dispatchers and their stub file/device backends are NOT
; used by these opcodes):
;
;   Port 0x00  VM_PORT_CONSOLE_OUT  write-only: low byte of data -> stdout
;   Port 0x01  VM_PORT_TIMER        read-only:  64-bit CPU timestamp (rdtsc)
;   Port 0x02  VM_PORT_RANDOM       read-only:  next PRNG value
;   Port 0x03  VM_PORT_MEM_FREE     read-only:  free virtual memory bytes
;   Port 0x04  VM_PORT_CYCLES       read-only:  executed cycle count
;   Port 0x05  VM_PORT_LAST_OPCODE  read-only:  last executed opcode byte
;
; Operand conventions (R encoding, single register operand):
;   READ_PORT  Vx   - Vx holds the port number; the value read replaces Vx
;   WRITE_PORT Vx   - Vx holds the port number; V(x+1) holds the data
;                     (WRITE_PORT V7 is ignored: there is no V8)
; Reads from unconnected ports return 0; writes to them are ignored.
;
; NETWORK_READ / NETWORK_WRITE (R_ADDR16) move bytes between VM memory and a
; 1KB loopback ring buffer (a virtual NIC in loopback mode):
;   NETWORK_WRITE Vx, [addr] - append Vx bytes from memory[addr] to the ring
;   NETWORK_READ  Vx, [addr] - take up to Vx bytes from the ring into memory
; Both clamp to the space/data available and to the end of the 64KB address
; space, write the actual byte count back to Vx, and update FLAG_ZERO.
;
; ============================================================================

bits 64
section .text

; ============================================================================
; Include configuration
; ============================================================================
%include "config/isa_config.asm"
%include "config/vm_config.asm"
%include "data/externs.asm"

extern vm_get_random
extern vm_get_memory_info

; Native virtual port map
%define VM_PORT_CONSOLE_OUT 0x00
%define VM_PORT_TIMER       0x01
%define VM_PORT_RANDOM      0x02
%define VM_PORT_MEM_FREE    0x03
%define VM_PORT_CYCLES      0x04
%define VM_PORT_LAST_OPCODE 0x05

; Loopback network ring buffer
%define VM_NET_BUF_SIZE     1024

; ============================================================================
; READ_PORT - Read from Virtual I/O Port (0x1F)
; Format: 0x1F [register]   (register holds the port number, result in-place)
; ============================================================================
opcode_read_port:
    push rbp
    mov rbp, rsp

    ; Load register number
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx rcx, byte [rbx]   ; zero-extend: stale upper bits would corrupt the index
    inc qword [vm_state_data + vm_state.pc]

    ; Validate register
    cmp cl, NUM_VREGS
    jge .done               ; invalid register: ignore (defensive; the
                            ; assembler can only emit V0-V7)

    ; The current register value is the port number
    lea rax, [vm_state_data + vm_state.registers]
    mov rdx, [rax + rcx*8]

    ; Preserve the register index across helper calls
    push rcx

    cmp rdx, VM_PORT_TIMER
    je .port_timer
    cmp rdx, VM_PORT_RANDOM
    je .port_random
    cmp rdx, VM_PORT_MEM_FREE
    je .port_mem_free
    cmp rdx, VM_PORT_CYCLES
    je .port_cycles
    cmp rdx, VM_PORT_LAST_OPCODE
    je .port_last_opcode

    ; CONSOLE_OUT is write-only; unconnected ports read as 0
    xor eax, eax
    jmp .store

.port_timer:
    rdtsc                       ; EDX:EAX = 64-bit timestamp counter
    shl rdx, 32
    or  rax, rdx
    jmp .store

.port_random:
    call vm_get_random
    jmp .store

.port_mem_free:
    call vm_get_memory_info     ; RCX = free virtual memory bytes
    mov rax, rcx
    jmp .store

.port_cycles:
    mov rax, [vm_state_data + vm_state.cycles]
    jmp .store

.port_last_opcode:
    movzx eax, byte [vm_state_data + vm_state.last_opcode]

.store:
    pop rcx
    lea rbx, [vm_state_data + vm_state.registers]
    mov [rbx + rcx*8], rax

    ; Track the zero flag like LOAD does
    test rax, rax
    jz .set_zero_flag
    and byte [vm_state_data + vm_state.flags], ~FLAG_ZERO
    jmp .done

.set_zero_flag:
    or byte [vm_state_data + vm_state.flags], FLAG_ZERO

.done:
    pop rbp
    ret

; ============================================================================
; WRITE_PORT - Write to Virtual I/O Port (0x20)
; Format: 0x20 [register]   (register holds the port, next register the data)
; Does not modify flags.
; ============================================================================
opcode_write_port:
    push rbp
    mov rbp, rsp

    ; Load register number
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx rcx, byte [rbx]
    inc qword [vm_state_data + vm_state.pc]

    ; Validate register AND the data register that follows it
    cmp cl, NUM_VREGS - 1
    jge .done                   ; V7 has no successor - ignore the write

    ; Port number from Vx, data from V(x+1)
    lea rax, [vm_state_data + vm_state.registers]
    mov rdx, [rax + rcx*8]          ; port
    mov rsi, [rax + rcx*8 + 8]      ; data

    cmp rdx, VM_PORT_CONSOLE_OUT
    jne .done                       ; all other ports are not writable

    ; Emit the low byte of the data to host stdout
    mov [vm_io_console_byte], sil
    mov rax, 1                      ; SYS_write
    mov rdi, 1                      ; STDOUT
    lea rsi, [vm_io_console_byte]
    mov rdx, 1
    syscall

.done:
    pop rbp
    ret

; ============================================================================
; NETWORK_READ - Read from Loopback Network Buffer (0x21)
; Format: 0x21 [register] [addr_low] [addr_high]
; Takes up to [register] bytes from the ring into memory[addr]; the register
; receives the actual byte count. FLAG_ZERO tracks the count.
; ============================================================================
opcode_network_read:
    push rbp
    mov rbp, rsp

    ; Load register number
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx rcx, byte [rbx]
    inc qword [vm_state_data + vm_state.pc]

    ; Validate register
    cmp cl, NUM_VREGS
    jge .done

    ; Load 16-bit destination address
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx edx, word [rbx]
    add qword [vm_state_data + vm_state.pc], 2

    ; n = min(requested, buffered, memory remaining from addr)
    lea rax, [vm_state_data + vm_state.registers]
    mov r10, [rax + rcx*8]          ; requested count
    mov r8, [vm_net_len]            ; bytes buffered
    cmp r10, r8
    cmova r10, r8
    mov r11, VM_MEMORY_SIZE
    sub r11, rdx
    cmp r10, r11
    cmova r10, r11

    ; Destination pointer
    mov rbx, vm_memory
    add rbx, rdx

    ; Read position = ring head (invariant: head < VM_NET_BUF_SIZE)
    mov rax, [vm_net_head]
    lea rsi, [vm_net_buf]
    xor r9, r9

.copy_loop:
    cmp r9, r10
    jge .copy_done
    mov dil, [rsi + rax]
    mov [rbx + r9], dil
    inc rax
    cmp rax, VM_NET_BUF_SIZE
    jb .no_wrap
    xor eax, eax
.no_wrap:
    inc r9
    jmp .copy_loop
.copy_done:

    ; Commit: head = current position, buffered -= n, register = count
    mov [vm_net_head], rax
    sub r8, r10
    mov [vm_net_len], r8
    lea rax, [vm_state_data + vm_state.registers]
    mov [rax + rcx*8], r10

    ; Zero flag from the byte count
    test r10, r10
    jz .set_zero_flag
    and byte [vm_state_data + vm_state.flags], ~FLAG_ZERO
    jmp .done

.set_zero_flag:
    or byte [vm_state_data + vm_state.flags], FLAG_ZERO

.done:
    pop rbp
    ret

; ============================================================================
; NETWORK_WRITE - Write to Loopback Network Buffer (0x22)
; Format: 0x22 [register] [addr_low] [addr_high]
; Appends up to [register] bytes from memory[addr] to the ring; the register
; receives the actual byte count. FLAG_ZERO tracks the count.
; ============================================================================
opcode_network_write:
    push rbp
    mov rbp, rsp

    ; Load register number
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx rcx, byte [rbx]
    inc qword [vm_state_data + vm_state.pc]

    ; Validate register
    cmp cl, NUM_VREGS
    jge .done

    ; Load 16-bit source address
    mov rax, [vm_state_data + vm_state.pc]
    mov rbx, vm_memory
    add rbx, rax
    movzx edx, word [rbx]
    add qword [vm_state_data + vm_state.pc], 2

    ; n = min(register length, ring space, memory remaining from addr)
    lea rax, [vm_state_data + vm_state.registers]
    mov r10, [rax + rcx*8]          ; requested count
    mov r8, [vm_net_len]            ; bytes buffered
    mov r9, VM_NET_BUF_SIZE
    sub r9, r8                      ; ring space left
    cmp r10, r9
    cmova r10, r9
    mov r11, VM_MEMORY_SIZE
    sub r11, rdx
    cmp r10, r11
    cmova r10, r11

    ; Source pointer
    mov rbx, vm_memory
    add rbx, rdx

    ; Write position = (head + len) % SIZE (head+len < 2*SIZE: one fix-up)
    mov rax, [vm_net_head]
    add rax, r8
    cmp rax, VM_NET_BUF_SIZE
    jb .pos_ok
    sub rax, VM_NET_BUF_SIZE
.pos_ok:
    lea rsi, [vm_net_buf]
    xor r9, r9

.copy_loop:
    cmp r9, r10
    jge .copy_done
    mov dil, [rbx + r9]
    mov [rsi + rax], dil
    inc rax
    cmp rax, VM_NET_BUF_SIZE
    jb .no_wrap
    xor eax, eax
.no_wrap:
    inc r9
    jmp .copy_loop
.copy_done:

    ; Commit: buffered += n, register = count
    add r8, r10
    mov [vm_net_len], r8
    lea rax, [vm_state_data + vm_state.registers]
    mov [rax + rcx*8], r10

    ; Zero flag from the byte count
    test r10, r10
    jz .set_zero_flag
    and byte [vm_state_data + vm_state.flags], ~FLAG_ZERO
    jmp .done

.set_zero_flag:
    or byte [vm_state_data + vm_state.flags], FLAG_ZERO

.done:
    pop rbp
    ret

; ============================================================================
; Data Section
; ============================================================================

section .data
    ; Loopback ring state (kept here, NOT in vm_state: vm_io.asm's habit of
    ; using registers[16+] for its tables overlaps vm_state.memory_map)
    vm_net_head: dq 0               ; read position
    vm_net_len:  dq 0               ; bytes currently buffered

section .bss
    vm_net_buf:         resb VM_NET_BUF_SIZE
    vm_io_console_byte: resb 1      ; scratch for the console-out port

