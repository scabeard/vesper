; ============================================================================
; Virtual ESP VM Configuration
; Memory layout, state management, and evasion parameters
; ============================================================================

; ============================================================================
; Memory Layout Configuration
; ============================================================================

; Memory segment boundaries
%define SEG_CODE_START    0x0000  ; Code segment start
%define SEG_CODE_END      0x0FFF  ; Code segment end (4KB)
%define SEG_DATA_START    0x1000  ; Data segment start
%define SEG_DATA_END      0x1FFF  ; Data segment end (4KB)
%define SEG_STACK_START   0x2000  ; Stack segment start
%define SEG_STACK_END     0x2FFF  ; Stack segment end (4KB)
%define SEG_HEAP_START    0x3000  ; Heap segment start
%define SEG_HEAP_END      0x3FFF  ; Heap segment end (4KB)
%define SEG_IO_START      0x4000  ; I/O segment start
%define SEG_IO_END        0x40FF  ; I/O segment end (256 bytes)
%define SEG_SYSTEM_START  0x4100  ; System segment start
%define SEG_SYSTEM_END    0x41FF  ; System segment end (256 bytes)
%define SEG_HIDDEN_START  0x4200  ; Hidden segment start (for evasion)
%define SEG_HIDDEN_END    0xFFFF  ; Hidden segment end (remaining memory)

; Memory protection flags
%define MEM_READ          0x01    ; Readable memory
%define MEM_WRITE         0x02    ; Writable memory
%define MEM_EXECUTE       0x04    ; Executable memory
%define MEM_HIDDEN        0x08    ; Hidden from analysis
%define MEM_ENCRYPTED     0x10    ; Encrypted memory
%define MEM_MALWARE       0x20    ; Contains malware code
%define MEM_SANDBOXED     0x40    ; Sandboxed memory
%define MEM_TRACE         0x80    ; Traced memory

; ============================================================================
; VM State Structure
; ============================================================================

; Virtual machine state structure
struc vm_state
    .magic:         resq 1        ; Magic number for VM identification
    .pc:            resq 1        ; Program counter
    .sp:            resq 1        ; Stack pointer
    .bp:            resq 1        ; Base pointer
    .flags:         resq 1        ; Status flags
    .cycles:        resq 1        ; Execution cycles counter
    .steps:         resq 1        ; Step counter for evasion
    .debug_mode:    resb 1        ; Debug mode flag
    .poly_mode:     resb 1        ; Polymorphic mode flag
    .evasion_level: resb 1        ; Evasion level (0-255)
    .malware_level: resb 1        ; Malware capability level (0-255)
    .last_opcode:   resb 1        ; Last executed opcode
    .reserved:      resd 1        ; Reserved for alignment
    .registers:     resq 16       ; 16 virtual registers (8 standard + 8 special)
    .memory_map:    resb 256      ; Memory protection map (256 bytes for 64KB)
    .running:       resb 1        ; VM execution running flag (appended; keep last)
endstruc

; ============================================================================
; Evasion Configuration
; ============================================================================

; Evasion levels
%define EVASION_NONE      0       ; No evasion (debug mode)
%define EVASION_LOW       64      ; Low evasion (basic obfuscation)
%define EVASION_MEDIUM     128     ; Medium evasion (polymorphic code)
%define EVASION_HIGH      192     ; High evasion (anti-analysis)
%define EVASION_MAXIMUM   255     ; Maximum evasion (full stealth)

; Debug detection methods
%define DEBUG_NONE        0       ; No debug detection
%define DEBUG_TIMING      1       ; Timing-based detection
%define DEBUG_API         2       ; API-based detection
%define DEBUG_MEMORY      3       ; Memory-based detection
%define DEBUG_ALL         255     ; All detection methods

; Sandbox detection techniques
%define SANDBOX_NONE      0       ; No sandbox detection
%define SANDBOX_HW_CHECK  1       ; Hardware virtualization check
%define SANDBOX_SW_CHECK  2       ; Software environment check
%define SANDBOX_USER_CHECK 3      ; User activity check
%define SANDBOX_ALL       255     ; All sandbox detection

; Polymorphic behavior settings
%define POLY_NONE         0       ; No polymorphic behavior
%define POLY_OPCODES      1       ; Change opcode mappings
%define POLY_OPERANDS     2       ; Change operand encoding
%define POLY_SEQUENCE     4       ; Change instruction sequences
%define POLY_ALL          255     ; Full polymorphic behavior

; ============================================================================
; Performance and Security Tuning
; ============================================================================

; Execution speed vs security trade-offs
%define SPEED_MAX         0       ; Maximum speed (less security)
%define SPEED_BALANCED    1       ; Balanced speed and security
%define SPEED_SECURE      2       ; Maximum security (slower)

; Memory encryption settings
%define ENC_NONE          0       ; No encryption
%define ENC_XOR           1       ; XOR encryption
%define ENC_ROT           2       ; Rotation encryption
%define ENC_POLY          3       ; Polymorphic encryption
%define ENC_AES           4       ; AES encryption (for malware payloads)

; Trace obfuscation levels
%define TRACE_NONE        0       ; No trace obfuscation
%define TRACE_JUNK        1       ; Add junk traces
%define TRACE_RANDOM      2       ; Randomize trace order
%define TRACE_ERASE       3       ; Erase traces periodically

; ============================================================================
; Malware Capability Configuration
; ============================================================================

; Persistence mechanisms
%define PERSIST_NONE      0       ; No persistence
%define PERSIST_REGISTRY  1       ; Registry-based persistence
%define PERSIST_SERVICE   2       ; Service-based persistence
%define PERSIST_STARTUP   4       ; Startup folder persistence
%define PERSIST_ALL       255     ; All persistence mechanisms

; Network capabilities
%define NET_NONE          0       ; No network access
%define NET_C2            1       ; Command & Control
%define NET_SCAN          2       ; Network scanning
%define NET_SPOOF         4       ; IP/MAC spoofing
%define NET_ALL           255     ; Full network capabilities

; File system capabilities
%define FILE_NONE         0       ; No file access
%define FILE_READ         1       ; Read files
%define FILE_WRITE        2       ; Write files
%define FILE_DELETE       4       ; Delete files
%define FILE_ENUM         8       ; Enumerate files
%define FILE_ALL          255     ; Full file system access

; Process capabilities
%define PROC_NONE         0       ; No process access
%define PROC_CREATE       1       ; Create processes
%define PROC_INJECT       2       ; Inject into processes
%define PROC_ENUM         4       ; Enumerate processes
%define PROC_KILL         8       ; Kill processes
%define PROC_ALL          255     ; Full process access

; Encryption capabilities
%define CRYPTO_NONE       0       ; No encryption
%define CRYPTO_AES        1       ; AES encryption
%define CRYPTO_RSA        2       ; RSA encryption
%define CRYPTO_CUSTOM     4       ; Custom encryption
%define CRYPTO_ALL        255     ; All encryption methods

; ============================================================================
; Error Handling and Recovery
; ============================================================================

; Error codes
%define ERR_SUCCESS       0       ; Success
%define ERR_INVALID_OPCODE 1      ; Invalid opcode
%define ERR_INVALID_ADDR  2       ; Invalid memory address
%define ERR_STACK_OVERFLOW 3      ; Stack overflow
%define ERR_STACK_UNDERFLOW 4     ; Stack underflow
%define ERR_DIVIDE_BY_ZERO 5      ; Division by zero
%define ERR_ACCESS_VIOLATION 6    ; Memory access violation
%define ERR_DEBUG_DETECTED 7      ; Debug environment detected
%define ERR_SANDBOX_DETECTED 8    ; Sandbox environment detected
%define ERR_POLY_MISMATCH  9      ; Polymorphic code mismatch
%define ERR_ENCRYPTION_FAIL 10    ; Encryption/decryption failed
%define ERR_NETWORK_FAIL   11     ; Network operation failed
%define ERR_FILE_FAIL      12     ; File operation failed
%define ERR_PROC_FAIL      13     ; Process operation failed

; Recovery actions
%define RECOVER_NONE      0       ; No recovery (halt)
%define RECOVER_RESET     1       ; Reset VM state
%define RECOVER_SKIP      2       ; Skip problematic instruction
%define RECOVER_POLY      3       ; Use polymorphic fallback
%define RECOVER_EVADE     4       ; Activate evasion mode
%define RECOVER_SELF_DESTRUCT 5   ; Self-destruct (anti-analysis)

; ============================================================================
; Debug and Analysis Support
; ============================================================================

; Debug flags
%define DBG_NONE          0       ; No debugging
%define DBG_TRACE         1       ; Instruction tracing
%define DBG_BREAKPOINT    2       ; Breakpoint support
%define DBG_MEMORY_DUMP   4       ; Memory dump capability
%define DBG_REG_DUMP      8       ; Register dump capability
%define DBG_PERF_COUNTER  16      ; Performance counters
%define DBG_EVASION_TRACE 32      ; Evasion behavior tracing
%define DBG_MALWARE_TRACE 64      ; Malware behavior tracing
%define DBG_ALL           255     ; All debugging features

; Analysis resistance
%define ANALYSIS_NONE     0       ; No analysis resistance
%define ANALYSIS_OBFUSCATE 1      ; Code obfuscation
%define ANALYSIS_POLYMORPHIC 2    ; Polymorphic code
%define ANALYSIS_METAMORPHIC 4    ; Metamorphic code
%define ANALYSIS_STEALTH   8      ; Stealth techniques
%define ANALYSIS_CRYPTIC   16     ; Cryptic encoding
%define ANALYSIS_ALL      255     ; Maximum analysis resistance

; ============================================================================
; Configuration Macros
; ============================================================================

; Macro to set VM configuration
%macro set_vm_config 8
    ; %1 = evasion_level, %2 = debug_mode, %3 = poly_mode
    ; %4 = memory_encryption, %5 = trace_obfuscation
    ; %6 = malware_capabilities, %7 = network_capabilities
    ; %8 = persistence_mechanisms
    
    %define CONFIG_EVASION_LEVEL %1
    %define CONFIG_DEBUG_MODE %2
    %define CONFIG_POLY_MODE %3
    %define CONFIG_MEM_ENCRYPTION %4
    %define CONFIG_TRACE_OBFUSCATION %5
    %define CONFIG_MALWARE_CAPS %6
    %define CONFIG_NET_CAPS %7
    %define CONFIG_PERSIST_CAPS %8
%endmacro

; Macro to check if feature is enabled
%macro feature_enabled 1
    (%1 != 0)
%endmacro

; Macro to get memory protection flags for a segment
%macro get_segment_protection 1
    ; %1 = segment start address
    %if %1 == SEG_CODE_START
        MEM_READ | MEM_EXECUTE
    %elif %1 == SEG_DATA_START
        MEM_READ | MEM_WRITE
    %elif %1 == SEG_STACK_START
        MEM_READ | MEM_WRITE | MEM_EXECUTE
    %elif %1 == SEG_HEAP_START
        MEM_READ | MEM_WRITE
    %elif %1 == SEG_IO_START
        MEM_READ | MEM_WRITE
    %elif %1 == SEG_SYSTEM_START
        MEM_READ | MEM_WRITE | MEM_HIDDEN
    %elif %1 == SEG_HIDDEN_START
        MEM_READ | MEM_WRITE | MEM_HIDDEN | MEM_ENCRYPTED | MEM_MALWARE
    %else
        MEM_READ | MEM_WRITE
    %endif
%endmacro
