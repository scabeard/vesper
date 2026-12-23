; Virtual ESP Network Scanner Tool
; VM-native network scanning with complete stealth
; for the Virtual ESP Malware Lab

%ifndef VM_NETWORK_SCANNER_ASM
%define VM_NETWORK_SCANNER_ASM

; Include kernel and g-socket definitions
%include "../os/kernel/vm_kernel.asm"
%include "vm_gsocket.asm"

; Scanner constants
MAX_SCANNER_THREADS   equ 256           ; Maximum concurrent scan threads

; Scanner data structures
section .data

; Scanner results
scanner_results:
    times MAX_SCANNER_THREADS dd 0      ; Array of scan results
scanner_count:
    dd 0                                ; Number of scan results

section .text

; Initialize network scanner
; Input: None
; Output: None
vm_network_scanner_init:
    push ebp
    mov ebp, esp
    push eax
    push ecx
    push edi
    
    ; Clear scanner results
    mov ecx, MAX_SCANNER_THREADS
    mov edi, scanner_results
    xor eax, eax
    rep stosd
    
    mov dword [scanner_count], 0
    
    mov eax, 1                          ; Success
    
    pop edi
    pop ecx
    pop eax
    pop ebp
    ret

; Network scanner main function
; Input: EAX = target IP range start, EBX = target IP range end, ECX = port
; Output: EAX = number of hosts found
vm_network_scanner:
    push ebp
    mov ebp, esp
    push eax
    push ebx
    push ecx
    push edx
    push esi
    push edi
    
    ; Clear previous results
    mov dword [scanner_count], 0
    
    ; Print scan header
    push ecx                          ; Port
    push ebx                          ; End IP
    push eax                          ; Start IP
    push dword MSG_SCANNER_HEADER
    call vm_print_formatted
    add esp, 16
    
    ; Scan IP range
    mov esi, eax                      ; Current IP = start IP
    
.scan_loop:
    cmp esi, ebx                      ; Compare with end IP
    jg .scan_done
    
    ; Test if host is alive
    push ecx                          ; Port
    push esi                          ; IP
    call vm_test_host_alive
    add esp, 8
    
    test eax, eax
    jz .next_host
    
    ; Host is alive, save result
    mov edi, [scanner_count]
    mov [scanner_results + edi*4], esi
    inc dword [scanner_count]
    
.next_host:
    inc esi                           ; Next IP
    jmp .scan_loop
    
.scan_done:
    ; Print results
    mov eax, [scanner_count]
    push eax
    push dword MSG_SCANNER_COMPLETE
    call vm_print_formatted
    add esp, 8
    
    call vm_print_scanner_results
    
    pop edi
    pop esi
    pop edx
    pop ecx
    pop ebx
    pop eax
    pop ebp
    ret

; Test if host is alive
; Input: EAX = IP, EBX = port
; Output: EAX = 1 if alive, 0 if dead
vm_test_host_alive:
    push ebp
    mov ebp, esp
    push ebx
    push ecx
    push edx
    
    ; Create g-socket
    mov eax, GSOCK_TCP
    mov ebx, GSOCK_ENC_NONE
    call vm_gsocket_create
    
    test eax, eax
    jle .test_failed
    
    mov ebx, eax                      ; g-socket ID
    
    ; Connect to target
    push dword 30000                  ; 30 second timeout
    push ebx                          ; g-socket ID
    push [ebp + 16]                   ; Port
    push [ebp + 12]                   ; IP
    call vm_gsocket_connect
    add esp, 16
    
    test eax, eax
    jl .connect_failed
    
    ; Connection successful
    mov eax, 1                        ; Host is alive
    
    ; Close g-socket
    push ebx
    call vm_gsocket_close
    add esp, 4
    
    jmp .test_done
    
.test_failed:
.connect_failed:
    xor eax, eax                      ; Host is dead
    
.test_done:
    pop edx
    pop ecx
    pop ebx
    pop ebp
    ret

; Print scanner results
vm_print_scanner_results:
    push eax
    push ecx
    push edx
    
    ; Print header
    push dword MSG_SCANNER_RESULTS_HEADER
    call vm_print_string
    add esp, 4
    
    ; Print each result
    mov ecx, 0
.print_scan_results:
    cmp ecx, [scanner_count]
    jge .print_scan_done
    
    mov eax, [scanner_results + ecx*4]
    push eax
    push dword MSG_SCANNER_RESULT_HOST
    call vm_print_formatted
    add esp, 8
    
    inc ecx
    jmp .print_scan_results
    
.print_scan_done:
    pop edx
    pop ecx
    pop eax
    ret

; String constants
MSG_SCANNER_HEADER        db "Network Scanner: %d.%d.%d.%d to %d.%d.%d.%d, port %d", 10, 0
MSG_SCANNER_COMPLETE      db "Scan complete: %d hosts found", 10, 0
MSG_SCANNER_RESULTS_HEADER db "=== Live Hosts ===", 10, 0
MSG_SCANNER_RESULT_HOST   db "  Host %d.%d.%d.%d: ALIVE", 10, 0

%endif ; VM_NETWORK_SCANNER_ASM
