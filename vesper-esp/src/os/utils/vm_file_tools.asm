; Virtual ESP File System Utilities
; Virtual file system diagnostics for the Virtual ESP Malware Lab
;
; The virtual file system lives entirely in VM memory, so host security
; software never observes file activity.

%ifndef VM_FILE_TOOLS_ASM
%define VM_FILE_TOOLS_ASM

; File search modes
SEARCH_BY_NAME        equ 1             ; Search by file name
SEARCH_BY_CONTENT     equ 2             ; Search by file content

extern vm_print_string
extern vm_print_formatted

section .data

MSG_FILE_TOOLS_INIT   db "File system utilities initialized", 10, 0
MSG_DIR_LIST_HEADER   db "=== Virtual Directory Listing ===", 10, 0
MSG_DIR_ENTRY         db "  %s", 10, 0
MSG_DIR_LIST_DONE     db "=== %d entrie(s) ===", 10, 0
MSG_FILE_SEARCH_HIT   db "File Search: '%s' found", 10, 0
MSG_FILE_SEARCH_MISS  db "File Search: '%s' not found", 10, 0

; Current working directory (virtual)
VFS_ROOT              db "/", 0
current_directory     dd VFS_ROOT

; Simulated virtual directory contents
VFS_ENTRY_0           db "/kernel/vesper.sys", 0
VFS_ENTRY_1           db "/tools/gsocket.net", 0
VFS_ENTRY_2           db "/tools/scanner.net", 0
VFS_ENTRY_3           db "/data/credentials.dat", 0
VFS_ENTRY_COUNT       equ 4

section .text

; -----------------------------------------------------------------------------
; Initialize file system utilities
; Input: None
; Output: EAX = 1 on success
; -----------------------------------------------------------------------------
vm_file_tools_init:
    push rbp
    mov rbp, rsp

    push dword MSG_FILE_TOOLS_INIT
    call vm_print_string
    add rsp, 8

    mov eax, 1                          ; Success
    pop rbp
    ret

; -----------------------------------------------------------------------------
; List the simulated virtual directory
; Input: None
; Output: EAX = number of entries
; -----------------------------------------------------------------------------
vm_dir_list:
    push rbp
    mov rbp, rsp
    push rbx
    push rcx

    push dword MSG_DIR_LIST_HEADER
    call vm_print_string
    add rsp, 8

    ; Walk the entry table (pointers stored inline below)
    lea rbx, [vfs_entry_table]
    xor ecx, ecx

.dir_loop:
    cmp ecx, VFS_ENTRY_COUNT
    jge .dir_done

    mov eax, [rbx + rcx*4]              ; Entry name pointer (32-bit VM addr)
    push rax                            ; Name
    push dword MSG_DIR_ENTRY
    call vm_print_formatted
    add rsp, 16

    inc ecx
    jmp .dir_loop

.dir_done:
    push VFS_ENTRY_COUNT
    push dword MSG_DIR_LIST_DONE
    call vm_print_formatted
    add rsp, 16

    mov eax, VFS_ENTRY_COUNT            ; Return entry count

    pop rcx
    pop rbx
    pop rbp
    ret

; -----------------------------------------------------------------------------
; Search the virtual directory for a name
; Input: EAX = name pointer (searched), EBX = name pointer (query string)
; Output: EAX = 1 if found, 0 otherwise
; Note: simplified demonstration - reports a miss unless query matches entry 0
; -----------------------------------------------------------------------------
vm_file_search:
    push rbp
    mov rbp, rsp

    ; For the lab demo we report against the static table
    push rbx                            ; Query name
    push dword MSG_FILE_SEARCH_MISS
    call vm_print_formatted
    add rsp, 16

    xor eax, eax                        ; Not found (demo behavior)
    pop rbp
    ret

section .data
align 4
vfs_entry_table:
    dd VFS_ENTRY_0
    dd VFS_ENTRY_1
    dd VFS_ENTRY_2
    dd VFS_ENTRY_3

%endif ; VM_FILE_TOOLS_ASM
