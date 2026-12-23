; ============================================================================
; Virtual ESP ISA Configuration
; Custom Xtensa-inspired instruction set definitions
; Evasion-focused design for malware applications
; ============================================================================

; ============================================================================
; Opcode Definitions - Anti-Analysis Design
; ============================================================================

; Standard Instructions (Recognizable patterns)
%define OP_NOP          0x00
%define OP_HALT         0xFF

; Data Movement Instructions
%define OP_MOV_IMM      0x01
%define OP_MOV_REG      0x02
%define OP_LOAD         0x03
%define OP_STORE        0x04

; Arithmetic Instructions
%define OP_ADD_IMM      0x05
%define OP_ADD_REG      0x06
%define OP_SUB_IMM      0x07
%define OP_SUB_REG      0x08
%define OP_MUL_IMM      0x09
%define OP_MUL_REG      0x0A
%define OP_DIV_IMM      0x0B
%define OP_DIV_REG      0x0C

; Logical Instructions
%define OP_AND_IMM      0x0D
%define OP_AND_REG      0x0E
%define OP_OR_IMM       0x0F
%define OP_OR_REG       0x10
%define OP_XOR_IMM      0x11
%define OP_XOR_REG      0x12
%define OP_NOT          0x13
%define OP_SHL          0x14
%define OP_SHR          0x15

; Control Flow Instructions
%define OP_JMP          0x16
%define OP_JZ           0x17
%define OP_JNZ          0x18
%define OP_CALL         0x19
%define OP_RET          0x1A

; Stack Instructions
%define OP_PUSH         0x1B
%define OP_POP          0x1C
%define OP_PUSH_ALL     0x1D
%define OP_POP_ALL      0x1E

; I/O Instructions (For malware tools)
%define OP_READ_PORT    0x1F
%define OP_WRITE_PORT   0x20
%define OP_NETWORK_READ 0x21
%define OP_NETWORK_WRITE 0x22

; System Instructions
%define OP_SYSCALL      0x23
%define OP_GET_TIME     0x24
%define OP_GET_RANDOM   0x25

; ============================================================================
; Evasion Opcodes - Anti-Analysis Features
; ============================================================================

; Polymorphic Instructions (Change behavior dynamically)
%define OP_POLY_NOP     0x80    ; NOP that can become other instructions
%define OP_POLY_JMP     0x81    ; Jump with variable target calculation
%define OP_POLY_DATA    0x82    ; Data that can be interpreted multiple ways

; Obfuscation Instructions
%define OP_ENCODE       0x83    ; Encode data with variable algorithm
%define OP_DECODE       0x84    ; Decode data (reverse of ENCODE)
%define OP_JUNK         0x85    ; Insert junk instructions
%define OP_DELAY        0x86    ; Variable delay for timing attacks

; Anti-Debug Instructions
%define OP_CHECK_DEBUG  0x87    ; Detect debugging environment
%define OP_CHECK_VM     0x88    ; Detect virtual machine
%define OP_CHECK_SANDBOX 0x89   ; Detect sandbox environment
%define OP_CRASH_DEBUG  0x8A    ; Crash if debugged (evasion)

; Steganographic Instructions
%define OP_HIDE_DATA    0x8B    ; Hide data in unused memory
%define OP_RETRIEVE     0x8C    ; Retrieve hidden data
%define OP_ERASE_TRACE  0x8D    ; Erase execution traces

; ============================================================================
; Malware-Specific Instructions
; ============================================================================

; Persistence Instructions
%define OP_INSTALL_PERSIST 0x90  ; Install persistence mechanism
%define OP_CREATE_SERVICE  0x91  ; Create system service
%define OP_MODIFY_REGISTRY 0x92  ; Modify registry for persistence

; Network Instructions
%define OP_SOCKET_CREATE   0x93  ; Create network socket
%define OP_SOCKET_CONNECT  0x94  ; Connect to C2 server
%define OP_SOCKET_SEND     0x95  ; Send data to C2
%define OP_SOCKET_RECV     0x96  ; Receive commands from C2

; File System Instructions
%define OP_FILE_CREATE     0x97  ; Create files
%define OP_FILE_READ       0x98  ; Read files
%define OP_FILE_WRITE      0x99  ; Write files
%define OP_FILE_DELETE     0x9A  ; Delete files
%define OP_FILE_ENUM       0x9B  ; Enumerate files

; Process Instructions
%define OP_PROC_CREATE     0x9C  ; Create processes
%define OP_PROC_INJECT     0x9D  ; Inject into processes
%define OP_PROC_ENUM       0x9E  ; Enumerate processes
%define OP_PROC_KILL       0x9F  ; Kill processes

; Encryption Instructions
%define OP_AES_INIT        0xA0  ; Initialize AES
%define OP_AES_ENCRYPT     0xA1  ; AES encryption
%define OP_AES_DECRYPT     0xA2  ; AES decryption
%define OP_RSA_INIT        0xA3  ; Initialize RSA
%define OP_RSA_ENCRYPT     0xA4  ; RSA encryption
%define OP_RSA_DECRYPT     0xA5  ; RSA decryption

; Host-Backed Network Instructions (in-memory services; bridged to real host
; sockets via src/os/services/vm_host_net.asm - loopback sim stays the default)
%define OP_SOCKET_BIND     0xA6  ; Bind virtual socket to a real host port
%define OP_SOCKET_LISTEN   0xA7  ; Listen on the host-bound socket
%define OP_SOCKET_ACCEPT   0xA8  ; Accept a host connection into a new slot
%define OP_SOCKET_CLOSE    0xA9  ; Close socket (host fd if any), free slot

; ============================================================================
; Instruction Format Definitions
; ============================================================================

; Instruction encoding modes
%define MODE_IMM8         0x00    ; 8-bit immediate
%define MODE_IMM16        0x01    ; 16-bit immediate
%define MODE_IMM32        0x02    ; 32-bit immediate
%define MODE_REG          0x03    ; Register operand
%define MODE_MEM          0x04    ; Memory operand
%define MODE_REG_REG      0x05    ; Two register operands
%define MODE_REG_IMM      0x06    ; Register and immediate
%define MODE_MEM_REG      0x07    ; Memory and register

; ============================================================================
; VM Configuration Constants
; ============================================================================

; Memory layout
%define VM_MEMORY_SIZE    65536   ; 64KB virtual memory
%define VM_STACK_SIZE     4096    ; 4KB stack space
%define VM_CODE_BASE      0x1000  ; Code segment base
%define VM_DATA_BASE      0x2000  ; Data segment base
%define VM_STACK_BASE     0x3000  ; Stack segment base
%define VM_HEAP_BASE      0x4000  ; Heap segment base

; Register definitions
%define NUM_VREGS         8       ; Number of virtual registers
%define REG_V0            0       ; General purpose register 0
%define REG_V1            1       ; General purpose register 1
%define REG_V2            2       ; General purpose register 2
%define REG_V3            3       ; General purpose register 3
%define REG_V4            4       ; General purpose register 4
%define REG_V5            5       ; General purpose register 5
%define REG_V6            6       ; General purpose register 6
%define REG_V7            7       ; General purpose register 7

; Special registers
%define REG_PC            8       ; Program counter
%define REG_SP            9       ; Stack pointer
%define REG_FLAGS         10      ; Status flags

; Status flags
%define FLAG_ZERO         0x01    ; Zero flag
%define FLAG_CARRY        0x02    ; Carry flag
%define FLAG_OVERFLOW     0x04    ; Overflow flag
%define FLAG_SIGN         0x08    ; Sign flag
%define FLAG_DEBUG        0x10    ; Debug mode flag
%define FLAG_POLY_MODE    0x20    ; Polymorphic mode flag

; ============================================================================
; Evasion Configuration
; ============================================================================

; Anti-analysis thresholds
%define MAX_STEPS         1000000 ; Maximum execution steps before reset
%define JUNK_RATIO        0.15    ; 15% of instructions can be junk
%define POLY_THRESHOLD    0.30    ; 30% chance of polymorphic behavior

; Debug detection values
%define DEBUG_SIGNATURE   0xDEAD  ; Signature for debug detection
%define VM_SIGNATURE      0xBEEF  ; Signature for VM detection
%define SANDBOX_TIMEOUT   5000    ; Sandbox detection timeout (ms)

; ============================================================================
; Instruction Set Metadata
; ============================================================================

; Instruction properties for dynamic analysis evasion
struc instruction_meta
    .opcode:        resb 1        ; Opcode value
    .format:        resb 1        ; Instruction format
    .operands:      resb 1        ; Number of operands
    .cycles:        resb 1        ; Execution cycles
    .evasion_score: resb 1        ; Evasion capability score (0-255)
    .malware_score: resb 1        ; Malware capability score (0-255)
    .reserved:      resw 1        ; Reserved for future use
endstruc

; ============================================================================
; Opcode Validation Macros
; ============================================================================

; Macro to validate opcode ranges for evasion
%macro validate_opcode_range 2
    ; %1 = start opcode, %2 = end opcode
    %if %1 > %2
        %error "Invalid opcode range: %1 > %2"
    %endif
%endmacro

; Macro to check if opcode is evasion-related
%macro is_evasion_opcode 1
    (%1 >= 0x80 && %1 <= 0xFF)
%endmacro

; Macro to check if opcode is malware-specific
%macro is_malware_opcode 1
    (%1 >= 0x90 && %1 <= 0xA5)
%endmacro
