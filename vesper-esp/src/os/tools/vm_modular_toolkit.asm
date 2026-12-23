; Virtual ESP Modular Toolkit
; VM-native modular hacking tools system
; Load only the tools you need inside the VM
; for the Virtual ESP Malware Lab

%ifndef VM_MODULAR_TOOLKIT_ASM
%define VM_MODULAR_TOOLKIT_ASM

; Include kernel and g-socket definitions
%include "../kernel/vm_kernel.asm"
%include "../network/vm_gsocket.asm"

; External references (hacking tools suite + host bridge)
extern vm_print_formatted
extern vm_network_scanner
extern vm_credential_dumper
extern vm_privilege_escalator
extern vm_data_exfiltrator
extern vm_memory_analyzer
; When the process utilities are included in the same build unit they provide
; vm_process_monitor locally; otherwise it comes from the hacking tools suite.
%ifndef VM_PROCESS_TOOLS_ASM
extern vm_process_monitor
%endif
extern vm_network_sniffer
extern vm_file_searcher

; Tool module IDs
TOOL_ID_CREDENTIAL_DUMPER equ 1         ; Credential extraction tool
TOOL_ID_NETWORK_SCANNER   equ 2         ; Network scanning tool
TOOL_ID_PRIVILEGE_ESCALATOR equ 3       ; Privilege escalation tool
TOOL_ID_DATA_EXFILTRATOR  equ 4         ; Data exfiltration tool
TOOL_ID_MEMORY_ANALYZER   equ 5         ; Memory analysis tool
TOOL_ID_PROCESS_MONITOR   equ 6         ; Process monitoring tool
TOOL_ID_NETWORK_SNIFFER   equ 7         ; Network packet sniffer
TOOL_ID_FILE_SEARCHER     equ 8         ; File search and analysis tool

; Tool states
TOOL_STATE_UNLOADED     equ 0           ; Tool not loaded
TOOL_STATE_LOADED       equ 1           ; Tool loaded but not running
TOOL_STATE_RUNNING      equ 2           ; Tool currently executing
TOOL_STATE_ERROR        equ 3           ; Tool in error state

; Maximum concurrent tools
MAX_TOOLS               equ 8           ; Maximum 8 tools loaded

; Tool metadata structure
struc tool_metadata
.id:                resd 1            ; Tool ID
.state:             resd 1            ; Tool state
.entry_point:       resd 1            ; Tool entry point address
.size:              resd 1            ; Tool size in bytes
.memory_required:   resd 1            ; Memory required
.description:       resb 64           ; Tool description
endstruc

; Toolkit data structures
section .data

; Loaded tools array
loaded_tools:
    times MAX_TOOLS dd 0                ; Array of tool_metadata pointers

; Tool count
tool_count:
    dd 0                                ; Number of loaded tools

; Available tool modules
tool_modules:
    ; Tool ID to module mapping
    dd TOOL_ID_CREDENTIAL_DUMPER
    dd vm_credential_dumper_entry
    dd TOOL_ID_NETWORK_SCANNER
    dd vm_network_scanner_entry
    dd TOOL_ID_PRIVILEGE_ESCALATOR
    dd vm_privilege_escalator_entry
    dd TOOL_ID_DATA_EXFILTRATOR
    dd vm_data_exfiltrator_entry
    dd TOOL_ID_MEMORY_ANALYZER
    dd vm_memory_analyzer_entry
    dd TOOL_ID_PROCESS_MONITOR
    dd vm_process_monitor_entry
    dd TOOL_ID_NETWORK_SNIFFER
    dd vm_network_sniffer_entry
    dd TOOL_ID_FILE_SEARCHER
    dd vm_file_searcher_entry
    
tool_modules_count:
    dd 8                                ; Number of available tools

section .text

; Initialize modular toolkit
; Input: None
; Output: None
vm_modular_toolkit_init:
    push rbp
    mov rbp, rsp
    push rax
    push rcx
    push rdi
    
    ; Clear loaded tools array
    mov ecx, MAX_TOOLS
    mov edi, loaded_tools
    xor eax, eax
    rep stosd
    
    mov dword [tool_count], 0
    
    ; Initialize g-socket system
    call vm_gsocket_init
    
    mov eax, 1                          ; Success
    
    pop rdi
    pop rcx
    pop rax
    pop rbp
    ret

; Load tool module into VM
; Input: EAX = tool ID
; Output: EAX = 0 on failure, 1 on success
vm_load_tool:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    
    ; Check if tool already loaded
    mov ecx, 0
.check_loaded_loop:
    cmp ecx, [tool_count]
    jge .check_loaded_done
    
    mov ebx, [loaded_tools + ecx*4]
    test ebx, ebx
    jz .next_check
    
    cmp [ebx + tool_metadata.id], eax
    je .tool_already_loaded
    
.next_check:
    inc ecx
    jmp .check_loaded_loop
    
.check_loaded_done:
    ; Find empty slot
    mov ecx, 0
.find_slot_loop:
    cmp ecx, MAX_TOOLS
    jge .no_slots_available
    
    mov ebx, [loaded_tools + ecx*4]
    test ebx, ebx
    jz .found_slot
    
    inc ecx
    jmp .find_slot_loop
    
.found_slot:
    ; Allocate tool metadata
    mov rbx, tool_metadata_size
    call vm_heap_alloc
    test rax, rax
    jz .allocation_failed
    
    mov ebx, eax                        ; Tool metadata pointer
    
    ; Initialize tool metadata
    mov eax, [rbp + 16]                 ; Tool ID
    mov [ebx + tool_metadata.id], eax
    mov [ebx + tool_metadata.state], dword TOOL_STATE_LOADED
    mov [ebx + tool_metadata.entry_point], dword 0
    mov [ebx + tool_metadata.size], dword 0
    mov [ebx + tool_metadata.memory_required], dword 0
    
    ; Set description based on tool ID
    call vm_get_tool_description
    mov esi, eax                        ; Description string
    mov edi, ebx
    add edi, tool_metadata.description
    mov ecx, 64
    xor eax, eax
    rep stosb                           ; Clear description
    
    ; Copy description
    mov esi, eax                        ; Get description again
    mov edi, ebx
    add edi, tool_metadata.description
.copy_description:
    lodsb
    stosb
    test al, al
    jnz .copy_description
    
    ; Add to loaded tools array
    mov [loaded_tools + ecx*4], ebx
    inc dword [tool_count]
    
    ; Load tool code
    push qword [rbp + 16]               ; Tool ID
    push rbx                            ; Tool metadata pointer
    call vm_load_tool_code
    add rsp, 16
    
    test eax, eax
    jle .load_failed
    
    mov eax, 1                          ; Success
    jmp .tool_loaded
    
.load_failed:
.allocation_failed:
.no_slots_available:
.tool_already_loaded:
    xor eax, eax                        ; Failure
    
.tool_loaded:
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret

; Execute loaded tool
; Input: EAX = tool ID, EBX = tool arguments pointer
; Output: EAX = tool return value
vm_execute_tool:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    
    ; Find tool
    mov ecx, 0
.find_tool_loop:
    cmp ecx, [tool_count]
    jge .tool_not_found
    
    mov ebx, [loaded_tools + ecx*4]
    test ebx, ebx
    jz .next_tool
    
    mov eax, [rbp + 16]                 ; Tool ID
    cmp [ebx + tool_metadata.id], eax
    je .tool_found
    
.next_tool:
    inc ecx
    jmp .find_tool_loop
    
.tool_not_found:
    xor eax, eax                        ; Tool not found
    jmp .execute_done
    
.tool_found:
    ; Check if tool is loaded
    cmp [ebx + tool_metadata.state], dword TOOL_STATE_LOADED
    jne .tool_not_loaded
    
    ; Get entry point
    mov esi, [ebx + tool_metadata.entry_point]
    test esi, esi
    jz .no_entry_point
    
    ; Execute tool
    push qword [rbp + 24]               ; Tool arguments
    call rsi
    add rsp, 8
    
    jmp .execute_done
    
.tool_not_loaded:
.no_entry_point:
    xor eax, eax                        ; Tool not ready
    
.execute_done:
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret

; Unload tool module
; Input: EAX = tool ID
; Output: EAX = 0 on failure, 1 on success
vm_unload_tool:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    
    ; Find tool
    mov ecx, 0
.find_tool_unload:
    cmp ecx, [tool_count]
    jge .tool_not_found_unload
    
    mov ebx, [loaded_tools + ecx*4]
    test ebx, ebx
    jz .next_tool_unload
    
    mov eax, [rbp + 16]                 ; Tool ID
    cmp [ebx + tool_metadata.id], eax
    je .tool_found_unload
    
.next_tool_unload:
    inc ecx
    jmp .find_tool_unload
    
.tool_not_found_unload:
    xor eax, eax                        ; Tool not found
    jmp .unload_done
    
.tool_found_unload:
    ; Free tool metadata
    push rbx
    call gsock_heap_free
    add rsp, 8
    
    ; Clear array entry
    mov [loaded_tools + ecx*4], dword 0
    
    ; Compact array
    mov edx, ecx
.compact_loop:
    cmp edx, MAX_TOOLS - 1
    jge .compact_done
    
    mov eax, [loaded_tools + edx*4 + 4]
    mov [loaded_tools + edx*4], eax
    inc edx
    jmp .compact_loop
    
.compact_done:
    ; Clear last entry
    mov [loaded_tools + (MAX_TOOLS-1)*4], dword 0
    
    ; Decrement count
    dec dword [tool_count]
    
    mov eax, 1                          ; Success
    
.unload_done:
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret

; List loaded tools
; Input: None
; Output: None
vm_list_tools:
    push rax
    push rcx
    push rdx
    
    ; Print header
    push dword MSG_TOOLKIT_HEADER
    call vm_print_string
    add rsp, 8
    
    ; Print each loaded tool
    mov ecx, 0
.print_tools_loop:
    cmp ecx, [tool_count]
    jge .print_tools_done
    
    mov ebx, [loaded_tools + ecx*4]
    test ebx, ebx
    jz .next_tool_print
    
    ; Print tool information
    mov eax, [ebx + tool_metadata.id]
    push rax
    push dword MSG_TOOL_INFO
    call vm_print_formatted
    add rsp, 16
    
    ; Print tool description
    mov esi, ebx
    add esi, tool_metadata.description
    push rsi
    push dword MSG_TOOL_DESC
    call vm_print_formatted
    add rsp, 16
    
.next_tool_print:
    inc ecx
    jmp .print_tools_loop
    
.print_tools_done:
    pop rdx
    pop rcx
    pop rax
    ret

; Get tool description
; Input: EAX = tool ID
; Output: EAX = pointer to description string
vm_get_tool_description:
    push rbx
    push rcx
    push rdx
    
    cmp eax, TOOL_ID_CREDENTIAL_DUMPER
    je .cred_desc
    cmp eax, TOOL_ID_NETWORK_SCANNER
    je .net_desc
    cmp eax, TOOL_ID_PRIVILEGE_ESCALATOR
    je .priv_desc
    cmp eax, TOOL_ID_DATA_EXFILTRATOR
    je .exfil_desc
    cmp eax, TOOL_ID_MEMORY_ANALYZER
    je .mem_desc
    cmp eax, TOOL_ID_PROCESS_MONITOR
    je .proc_desc
    cmp eax, TOOL_ID_NETWORK_SNIFFER
    je .sniff_desc
    cmp eax, TOOL_ID_FILE_SEARCHER
    je .file_desc
    
    mov eax, MSG_UNKNOWN_TOOL
    jmp .desc_done
    
.cred_desc:
    mov eax, MSG_TOOL_CRED_DESC
    jmp .desc_done
.net_desc:
    mov eax, MSG_TOOL_NET_DESC
    jmp .desc_done
.priv_desc:
    mov eax, MSG_TOOL_PRIV_DESC
    jmp .desc_done
.exfil_desc:
    mov eax, MSG_TOOL_EXFIL_DESC
    jmp .desc_done
.mem_desc:
    mov eax, MSG_TOOL_MEM_DESC
    jmp .desc_done
.proc_desc:
    mov eax, MSG_TOOL_PROC_DESC
    jmp .desc_done
.sniff_desc:
    mov eax, MSG_TOOL_SNIFF_DESC
    jmp .desc_done
.file_desc:
    mov eax, MSG_TOOL_FILE_DESC
    jmp .desc_done
    
.desc_done:
    pop rdx
    pop rcx
    pop rbx
    ret

; Load tool code implementation
; Input: EAX = tool ID, EBX = tool metadata pointer
; Output: EAX = 0 on failure, 1 on success
vm_load_tool_code:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    
    ; Find tool module entry point
    mov ecx, 0
.find_module_loop:
    cmp ecx, [tool_modules_count]
    jge .module_not_found
    
    lea edx, [tool_modules + ecx*8]     ; Each entry is 2 dwords
    mov eax, [rbp + 16]                 ; Tool ID
    cmp [edx], eax                      ; Compare tool ID
    je .module_found
    
    inc ecx
    jmp .find_module_loop
    
.module_not_found:
    xor eax, eax                        ; Module not found
    jmp .load_code_done
    
.module_found:
    ; Get entry point
    lea edx, [tool_modules + ecx*8]     ; Each entry is 2 dwords
    mov esi, [edx + 4]                  ; Entry point
    
    ; Set entry point in metadata
    mov [ebx + tool_metadata.entry_point], esi
    
    ; Set default sizes (would be loaded from actual module)
    mov [ebx + tool_metadata.size], dword 1024
    mov [ebx + tool_metadata.memory_required], dword 2048
    
    ; Update state to loaded
    mov [ebx + tool_metadata.state], dword TOOL_STATE_LOADED
    
    mov eax, 1                          ; Success
    
.load_code_done:
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret

; Tool entry points (placeholders for actual tool implementations)
vm_credential_dumper_entry:
    ; Entry point for credential dumper
    ; Input: EBX = arguments pointer
    ; Output: EAX = result
    push rbp
    mov rbp, rsp
    
    ; Call actual credential dumper
    call vm_credential_dumper
    
    pop rbp
    ret

vm_network_scanner_entry:
    ; Entry point for network scanner
    ; Input: EBX = arguments pointer
    ; Output: EAX = result
    push rbp
    mov rbp, rsp
    
    ; Call actual network scanner
    call vm_network_scanner
    
    pop rbp
    ret

vm_privilege_escalator_entry:
    ; Entry point for privilege escalator
    ; Input: EBX = arguments pointer
    ; Output: EAX = result
    push rbp
    mov rbp, rsp
    
    ; Call actual privilege escalator
    call vm_privilege_escalator
    
    pop rbp
    ret

vm_data_exfiltrator_entry:
    ; Entry point for data exfiltrator
    ; Input: EBX = arguments pointer
    ; Output: EAX = result
    push rbp
    mov rbp, rsp
    
    ; Call actual data exfiltrator
    call vm_data_exfiltrator
    
    pop rbp
    ret

vm_memory_analyzer_entry:
    ; Entry point for memory analyzer
    ; Input: EBX = arguments pointer
    ; Output: EAX = result
    push rbp
    mov rbp, rsp
    
    ; Call actual memory analyzer
    call vm_memory_analyzer
    
    pop rbp
    ret

vm_process_monitor_entry:
    ; Entry point for process monitor
    ; Input: EBX = arguments pointer
    ; Output: EAX = result
    push rbp
    mov rbp, rsp
    
    ; Call actual process monitor
    call vm_process_monitor
    
    pop rbp
    ret

vm_network_sniffer_entry:
    ; Entry point for network sniffer
    ; Input: EBX = arguments pointer
    ; Output: EAX = result
    push rbp
    mov rbp, rsp
    
    ; Call actual network sniffer
    call vm_network_sniffer
    
    pop rbp
    ret

vm_file_searcher_entry:
    ; Entry point for file searcher
    ; Input: EBX = arguments pointer
    ; Output: EAX = result
    push rbp
    mov rbp, rsp
    
    ; Call actual file searcher
    call vm_file_searcher
    
    pop rbp
    ret

; Calculate sizes (struc already defines tool_metadata_size)
toolkit_code_size equ $ - vm_modular_toolkit_init

; String constants
MSG_TOOLKIT_HEADER      db "=== Loaded Tools ===", 10, 0
MSG_TOOL_INFO           db "Tool ID: %d", 10, 0
MSG_TOOL_DESC           db "  Description: %s", 10, 0
MSG_UNKNOWN_TOOL        db "Unknown Tool", 0

MSG_TOOL_CRED_DESC      db "Credential Dumper - Extract passwords and hashes from VM memory", 0
MSG_TOOL_NET_DESC       db "Network Scanner - Scan networks and discover hosts", 0
MSG_TOOL_PRIV_DESC      db "Privilege Escalator - Escalate VM process privileges", 0
MSG_TOOL_EXFIL_DESC     db "Data Exfiltrator - Extract data via HTTP/DNS/Steganography", 0
MSG_TOOL_MEM_DESC       db "Memory Analyzer - Analyze VM memory for patterns and secrets", 0
MSG_TOOL_PROC_DESC      db "Process Monitor - Monitor and analyze VM processes", 0
MSG_TOOL_SNIFF_DESC     db "Network Sniffer - Capture and analyze network traffic", 0
MSG_TOOL_FILE_DESC      db "File Searcher - Search and analyze files in VM", 0

%endif ; VM_MODULAR_TOOLKIT_ASM
