; ============================================================================
; Virtual ESP External Function Declarations
; Global declarations for all external functions used across modules
; ============================================================================

; ============================================================================
; VM State Data (from vm_state.asm)
; ============================================================================
extern vm_state_data    ; VM state structure
extern vm_memory        ; Virtual memory space

; ============================================================================
; Opcode Functions (from opcodes modules)
; ============================================================================
extern opcode_nop
extern opcode_halt
extern opcode_mov_imm
extern opcode_mov_reg
extern opcode_load
extern opcode_store
extern opcode_add_imm
extern opcode_add_reg
extern opcode_sub_imm
extern opcode_sub_reg
extern opcode_mul_imm
extern opcode_mul_reg
extern opcode_div_imm
extern opcode_div_reg
extern opcode_and_imm
extern opcode_and_reg
extern opcode_or_imm
extern opcode_or_reg
extern opcode_xor_imm
extern opcode_xor_reg
extern opcode_not
extern opcode_shl
extern opcode_shr
extern opcode_jmp
extern opcode_jz
extern opcode_jnz
extern opcode_call
extern opcode_ret
extern opcode_push
extern opcode_pop
extern opcode_push_all
extern opcode_pop_all
extern opcode_read_port
extern opcode_write_port
extern opcode_network_read
extern opcode_network_write
extern opcode_syscall
extern opcode_get_time
extern opcode_get_random
; Evasion opcode handlers (op_evasion.asm) - reached via the dispatcher's
; unknown-opcode path -> vm_handle_evasion_opcode, not the jump table
extern opcode_encode
extern opcode_decode
extern opcode_junk
extern opcode_delay
; Malware-capability opcode handlers (op_malware.asm / op_crypto.asm) -
; sandboxed simulations wired into the jump table like the core ranges
extern opcode_install_persist
extern opcode_create_service
extern opcode_modify_registry
extern opcode_socket_create
extern opcode_socket_connect
extern opcode_socket_send
extern opcode_socket_recv
extern opcode_file_create
extern opcode_file_read
extern opcode_file_write
extern opcode_file_delete
extern opcode_file_enum
extern opcode_proc_create
extern opcode_proc_inject
extern opcode_proc_enum
extern opcode_proc_kill
extern opcode_aes_init
extern opcode_aes_encrypt
extern opcode_aes_decrypt
extern opcode_rsa_init
extern opcode_rsa_encrypt
extern opcode_rsa_decrypt
; Host-backed network opcodes (op_malware.asm) - the in-memory services range
extern opcode_socket_bind
extern opcode_socket_listen
extern opcode_socket_accept
extern opcode_socket_close
; Host networking bridge (src/os/services/vm_host_net.asm)
extern vm_host_tcp_open
extern vm_host_bind
extern vm_host_listen
extern vm_host_accept
extern vm_host_send_all
extern vm_host_recv
extern vm_host_close

; ============================================================================
; VM State Functions (from vm_state.asm)
; ============================================================================
extern vm_init_state
extern vm_check_debug
extern vm_check_sandbox
extern vm_activate_evasion
extern vm_check_memory_access
extern vm_get_polymorphic_opcode

; ============================================================================
; Evasion Functions (from evasion.asm)
; ============================================================================
extern vm_check_evasion_triggers
extern vm_handle_evasion_opcode

; ============================================================================
; Utility Functions (from vm_state.asm)
; ============================================================================
extern vm_get_random
extern vm_shuffle_opcodes
extern vm_init_memory_map
extern vm_init_polymorphic_mappings
extern vm_seed_random
extern vm_check_software_breakpoints
extern vm_encrypt_sensitive_memory

; ============================================================================
; Evasion Utility Functions (from evasion.asm)
; ============================================================================
extern vm_transform_instruction
extern vm_calculate_variable_jump
extern vm_interpret_data_polymorphically
extern vm_hide_data_in_memory
extern vm_retrieve_hidden_data
extern vm_erase_execution_traces
extern vm_check_memory_patterns
