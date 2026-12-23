# Virtual ESP Malware Build System
# Modular Xtensa-inspired VM with evasion features

# Compiler and assembler settings
AS = nasm
CC = gcc
LD = ld

# Output directories
BUILD_DIR = build
SRC_DIR = src
VM_DIR = $(SRC_DIR)/vm
MODULES_DIR = $(VM_DIR)/modules

# Target files
MODULAR_TARGET = vesper-esp-modular

# Source files
CONFIG_ISA = $(MODULES_DIR)/config/isa_config.asm
CONFIG_VM = $(MODULES_DIR)/config/vm_config.asm
UTIL_VM_STATE = $(MODULES_DIR)/utils/vm_state.asm
OPCODE_MOV = $(MODULES_DIR)/opcodes/op_mov.asm
OPCODE_ARITH = $(MODULES_DIR)/opcodes/op_arith.asm
OPCODE_LOGIC = $(MODULES_DIR)/opcodes/op_logic.asm
OPCODE_JUMP = $(MODULES_DIR)/opcodes/op_jump.asm
OPCODE_STACK = $(MODULES_DIR)/opcodes/op_stack.asm
OPCODE_IO = $(MODULES_DIR)/opcodes/op_io.asm
OPCODE_SYSTEM = $(MODULES_DIR)/opcodes/op_system.asm
OPCODE_EVASION = $(MODULES_DIR)/opcodes/op_evasion.asm
OPCODE_MALWARE = $(MODULES_DIR)/opcodes/op_malware.asm
OPCODE_CRYPTO = $(MODULES_DIR)/opcodes/op_crypto.asm
TEST_NETWORKED = $(SRC_DIR)/os/test_networked_vm.asm

# Build flags
ASFLAGS = -f elf64 -I src/vm/modules -I src/os -I src/os/kernel -I src/os/utils/memory
CFLAGS = -m64 -O2 -fno-stack-protector -fno-pic
LDFLAGS = -m elf_x86_64

# Object files for modular build
MODULAR_OBJS = \
	$(BUILD_DIR)/dispatcher_main.o \
	$(BUILD_DIR)/vm_state.o \
	$(BUILD_DIR)/vm_memory.o \
	$(BUILD_DIR)/vm_io.o \
	$(BUILD_DIR)/op_mov.o \
	$(BUILD_DIR)/op_arith.o \
	$(BUILD_DIR)/op_logic.o \
	$(BUILD_DIR)/op_jump.o \
	$(BUILD_DIR)/op_stack.o \
	$(BUILD_DIR)/op_io.o \
	$(BUILD_DIR)/op_system.o \
	$(BUILD_DIR)/op_evasion.o \
	$(BUILD_DIR)/op_malware.o \
	$(BUILD_DIR)/op_crypto.o \
	$(BUILD_DIR)/evasion.o \
	$(BUILD_DIR)/vm_kernel.o \
	$(BUILD_DIR)/vm_process.o \
	$(BUILD_DIR)/vm_interrupts.o \
	$(BUILD_DIR)/vm_memory_tools_main.o \
	$(BUILD_DIR)/vm_memory_dump.o \
	$(BUILD_DIR)/vm_memory_analysis.o \
	$(BUILD_DIR)/vm_memory_search.o \
	$(BUILD_DIR)/vm_gsocket.o \
	$(BUILD_DIR)/vm_hacking_tools.o \
	$(BUILD_DIR)/vm_modular_toolkit.o \
	$(BUILD_DIR)/vm_loader.o \
	$(BUILD_DIR)/vm_host_bridge.o \
	$(BUILD_DIR)/vm_host_net.o

# Test programs are monolithic (they %include their own module copies), so
# they are assembled as standalone objects rather than linked into the
# modular executable.
TEST_OBJS = \
	$(BUILD_DIR)/test_os_kernel.o \
	$(BUILD_DIR)/test_networked_vm.o \
	$(BUILD_DIR)/test_external_loader.o

# Default target
all: modular

# Build modular version (default)
modular: $(BUILD_DIR)/$(MODULAR_TARGET)

# Create build directory
$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

# Assemble modular dispatcher main
$(BUILD_DIR)/dispatcher_main.o: $(MODULES_DIR)/dispatcher_main.asm $(CONFIG_ISA) $(CONFIG_VM) $(UTIL_VM_STATE) $(MODULES_DIR)/evasion.asm | $(BUILD_DIR)
	@echo "[$(AS)] Modular Dispatcher Main"
	$(AS) $(ASFLAGS) $(MODULES_DIR)/dispatcher_main.asm -o $@

# Assemble evasion module
$(BUILD_DIR)/evasion.o: $(MODULES_DIR)/evasion.asm $(CONFIG_ISA) $(CONFIG_VM) $(UTIL_VM_STATE) | $(BUILD_DIR)
	@echo "[$(AS)] Evasion Module"
	$(AS) $(ASFLAGS) $(MODULES_DIR)/evasion.asm -o $@

# Assemble VM state utilities
$(BUILD_DIR)/vm_state.o: $(UTIL_VM_STATE) $(CONFIG_ISA) $(CONFIG_VM) | $(BUILD_DIR)
	@echo "[$(AS)] VM State Utilities"
	$(AS) $(ASFLAGS) $(UTIL_VM_STATE) -o $@

# Assemble MOV operations
$(BUILD_DIR)/op_mov.o: $(OPCODE_MOV) $(CONFIG_ISA) $(CONFIG_VM) | $(BUILD_DIR)
	@echo "[$(AS)] MOV Operations"
	$(AS) $(ASFLAGS) $(OPCODE_MOV) -o $@

# Assemble memory management module
$(BUILD_DIR)/vm_memory.o: $(MODULES_DIR)/memory/vm_memory.asm $(CONFIG_ISA) $(CONFIG_VM) $(UTIL_VM_STATE) | $(BUILD_DIR)
	@echo "[$(AS)] Virtual Memory Manager"
	$(AS) $(ASFLAGS) $(MODULES_DIR)/memory/vm_memory.asm -o $@

# Assemble I/O subsystem module
$(BUILD_DIR)/vm_io.o: $(MODULES_DIR)/io/vm_io.asm $(CONFIG_ISA) $(CONFIG_VM) $(UTIL_VM_STATE) | $(BUILD_DIR)
	@echo "[$(AS)] Virtual I/O Subsystem"
	$(AS) $(ASFLAGS) $(MODULES_DIR)/io/vm_io.asm -o $@

# Assemble arithmetic operations
$(BUILD_DIR)/op_arith.o: $(OPCODE_ARITH) $(CONFIG_ISA) $(CONFIG_VM) | $(BUILD_DIR)
	@echo "[$(AS)] Arithmetic Operations"
	$(AS) $(ASFLAGS) $(OPCODE_ARITH) -o $@

# Assemble logic operations
$(BUILD_DIR)/op_logic.o: $(OPCODE_LOGIC) $(CONFIG_ISA) $(CONFIG_VM) | $(BUILD_DIR)
	@echo "[$(AS)] Logic Operations"
	$(AS) $(ASFLAGS) $(OPCODE_LOGIC) -o $@

# Assemble control flow operations
$(BUILD_DIR)/op_jump.o: $(OPCODE_JUMP) $(CONFIG_ISA) $(CONFIG_VM) | $(BUILD_DIR)
	@echo "[$(AS)] Control Flow Operations"
	$(AS) $(ASFLAGS) $(OPCODE_JUMP) -o $@

# Assemble stack operations
$(BUILD_DIR)/op_stack.o: $(OPCODE_STACK) $(CONFIG_ISA) $(CONFIG_VM) | $(BUILD_DIR)
	@echo "[$(AS)] Stack Operations"
	$(AS) $(ASFLAGS) $(OPCODE_STACK) -o $@

# Assemble I/O operations
$(BUILD_DIR)/op_io.o: $(OPCODE_IO) $(CONFIG_ISA) $(CONFIG_VM) | $(BUILD_DIR)
	@echo "[$(AS)] I/O Operations"
	$(AS) $(ASFLAGS) $(OPCODE_IO) -o $@

# Assemble system operations
$(BUILD_DIR)/op_system.o: $(OPCODE_SYSTEM) $(CONFIG_ISA) $(CONFIG_VM) | $(BUILD_DIR)
	@echo "[$(AS)] System Operations"
	$(AS) $(ASFLAGS) $(OPCODE_SYSTEM) -o $@

# Assemble evasion operations
$(BUILD_DIR)/op_evasion.o: $(OPCODE_EVASION) $(CONFIG_ISA) $(CONFIG_VM) | $(BUILD_DIR)
	@echo "[$(AS)] Evasion Operations"
	$(AS) $(ASFLAGS) $(OPCODE_EVASION) -o $@

# Assemble malware-capability operations
$(BUILD_DIR)/op_malware.o: $(OPCODE_MALWARE) $(CONFIG_ISA) $(CONFIG_VM) | $(BUILD_DIR)
	@echo "[$(AS)] Malware-Capability Operations"
	$(AS) $(ASFLAGS) $(OPCODE_MALWARE) -o $@

# Assemble crypto operations
$(BUILD_DIR)/op_crypto.o: $(OPCODE_CRYPTO) $(CONFIG_ISA) $(CONFIG_VM) | $(BUILD_DIR)
	@echo "[$(AS)] Crypto Operations"
	$(AS) $(ASFLAGS) $(OPCODE_CRYPTO) -o $@

# Assemble OS kernel modules
$(BUILD_DIR)/vm_kernel.o: $(SRC_DIR)/os/kernel/vm_kernel_modular.asm $(CONFIG_ISA) $(CONFIG_VM) $(UTIL_VM_STATE) | $(BUILD_DIR)
	@echo "[$(AS)] Virtual OS Kernel (Modular)"
	$(AS) $(ASFLAGS) $(SRC_DIR)/os/kernel/vm_kernel_modular.asm -o $@

$(BUILD_DIR)/vm_process.o: $(SRC_DIR)/os/kernel/vm_process.asm $(SRC_DIR)/os/kernel/vm_kernel_modular.asm $(CONFIG_ISA) $(CONFIG_VM) $(UTIL_VM_STATE) | $(BUILD_DIR)
	@echo "[$(AS)] Process Management"
	$(AS) $(ASFLAGS) $(SRC_DIR)/os/kernel/vm_process.asm -o $@

$(BUILD_DIR)/vm_interrupts.o: $(SRC_DIR)/os/kernel/vm_interrupts.asm $(SRC_DIR)/os/kernel/vm_kernel_modular.asm $(CONFIG_ISA) $(CONFIG_VM) $(UTIL_VM_STATE) | $(BUILD_DIR)
	@echo "[$(AS)] Interrupt System"
	$(AS) $(ASFLAGS) $(SRC_DIR)/os/kernel/vm_interrupts.asm -o $@

# Assemble system utilities - Memory Tools (Modular)
$(BUILD_DIR)/vm_memory_tools_main.o: $(SRC_DIR)/os/utils/memory/vm_memory_tools_main.asm $(SRC_DIR)/os/kernel/vm_kernel_modular.asm $(MODULES_DIR)/memory/vm_memory.asm $(CONFIG_ISA) $(CONFIG_VM) $(UTIL_VM_STATE) | $(BUILD_DIR)
	@echo "[$(AS)] Memory Tools Main Interface"
	$(AS) $(ASFLAGS) $(SRC_DIR)/os/utils/memory/vm_memory_tools_main.asm -o $@

$(BUILD_DIR)/vm_memory_dump.o: $(SRC_DIR)/os/utils/memory/vm_memory_dump.asm $(SRC_DIR)/os/kernel/vm_kernel_modular.asm $(MODULES_DIR)/memory/vm_memory.asm $(CONFIG_ISA) $(CONFIG_VM) $(UTIL_VM_STATE) | $(BUILD_DIR)
	@echo "[$(AS)] Memory Dump Module"
	$(AS) $(ASFLAGS) $(SRC_DIR)/os/utils/memory/vm_memory_dump.asm -o $@

$(BUILD_DIR)/vm_memory_analysis.o: $(SRC_DIR)/os/utils/memory/vm_memory_analysis.asm $(SRC_DIR)/os/kernel/vm_kernel_modular.asm $(MODULES_DIR)/memory/vm_memory.asm $(CONFIG_ISA) $(CONFIG_VM) $(UTIL_VM_STATE) | $(BUILD_DIR)
	@echo "[$(AS)] Memory Analysis Module"
	$(AS) $(ASFLAGS) $(SRC_DIR)/os/utils/memory/vm_memory_analysis.asm -o $@

$(BUILD_DIR)/vm_memory_search.o: $(SRC_DIR)/os/utils/memory/vm_memory_search.asm $(SRC_DIR)/os/kernel/vm_kernel_modular.asm $(MODULES_DIR)/memory/vm_memory.asm $(CONFIG_ISA) $(CONFIG_VM) $(UTIL_VM_STATE) | $(BUILD_DIR)
	@echo "[$(AS)] Memory Search Module"
	$(AS) $(ASFLAGS) $(SRC_DIR)/os/utils/memory/vm_memory_search.asm -o $@

# Assemble OS test program
$(BUILD_DIR)/test_os_kernel.o: $(SRC_DIR)/os/test_os_kernel.asm $(SRC_DIR)/os/kernel/vm_kernel_modular.asm $(SRC_DIR)/os/kernel/vm_process.asm $(SRC_DIR)/os/kernel/vm_interrupts.asm $(SRC_DIR)/os/utils/memory/vm_memory_tools_main.asm $(SRC_DIR)/os/utils/vm_network_tools.asm $(SRC_DIR)/os/utils/vm_file_tools.asm $(CONFIG_ISA) $(CONFIG_VM) $(UTIL_VM_STATE) | $(BUILD_DIR)
	@echo "[$(AS)] OS Kernel Test Program"
	$(AS) $(ASFLAGS) $(SRC_DIR)/os/test_os_kernel.asm -o $@

# Assemble modular toolkit
$(BUILD_DIR)/vm_modular_toolkit.o: $(SRC_DIR)/os/tools/vm_modular_toolkit.asm $(SRC_DIR)/os/kernel/vm_kernel_modular.asm $(SRC_DIR)/os/network/vm_gsocket.asm $(CONFIG_ISA) $(CONFIG_VM) $(UTIL_VM_STATE) | $(BUILD_DIR)
	@echo "[$(AS)] Modular Toolkit"
	$(AS) $(ASFLAGS) $(SRC_DIR)/os/tools/vm_modular_toolkit.asm -o $@

# Assemble networked test program
$(BUILD_DIR)/test_networked_vm.o: $(TEST_NETWORKED) $(SRC_DIR)/os/kernel/vm_kernel_modular.asm $(SRC_DIR)/os/kernel/vm_process.asm $(SRC_DIR)/os/kernel/vm_interrupts.asm $(SRC_DIR)/os/utils/memory/vm_memory_tools_main.asm $(SRC_DIR)/os/utils/vm_network_tools.asm $(SRC_DIR)/os/utils/vm_file_tools.asm $(SRC_DIR)/os/network/vm_gsocket.asm $(SRC_DIR)/os/tools/vm_modular_toolkit.asm $(CONFIG_ISA) $(CONFIG_VM) $(UTIL_VM_STATE) | $(BUILD_DIR)
	@echo "[$(AS)] Networked VM Test Program"
	$(AS) $(ASFLAGS) $(TEST_NETWORKED) -o $@

# Assemble networking modules
$(BUILD_DIR)/vm_gsocket.o: $(SRC_DIR)/os/network/vm_gsocket.asm $(SRC_DIR)/os/kernel/vm_kernel_modular.asm $(MODULES_DIR)/io/vm_io.asm $(CONFIG_ISA) $(CONFIG_VM) $(UTIL_VM_STATE) | $(BUILD_DIR)
	@echo "[$(AS)] g-socket Implementation"
	$(AS) $(ASFLAGS) $(SRC_DIR)/os/network/vm_gsocket.asm -o $@

$(BUILD_DIR)/vm_hacking_tools.o: $(SRC_DIR)/os/tools/vm_hacking_tools.asm $(SRC_DIR)/os/kernel/vm_kernel_modular.asm $(MODULES_DIR)/io/vm_io.asm $(SRC_DIR)/os/network/vm_gsocket.asm $(CONFIG_ISA) $(CONFIG_VM) $(UTIL_VM_STATE) | $(BUILD_DIR)
	@echo "[$(AS)] Hacking Tools Suite"
	$(AS) $(ASFLAGS) $(SRC_DIR)/os/tools/vm_hacking_tools.asm -o $@

# Assemble loader module
$(BUILD_DIR)/vm_loader.o: $(MODULES_DIR)/loader/vm_loader.asm $(CONFIG_ISA) $(CONFIG_VM) $(UTIL_VM_STATE) | $(BUILD_DIR)
	@echo "[$(AS)] Program Loader Module"
	$(AS) $(ASFLAGS) $(MODULES_DIR)/loader/vm_loader.asm -o $@

# Assemble external loader test
$(BUILD_DIR)/test_external_loader.o: $(MODULES_DIR)/test_external_loader.asm $(CONFIG_ISA) $(CONFIG_VM) $(UTIL_VM_STATE) $(MODULES_DIR)/io/vm_io.asm | $(BUILD_DIR)
	@echo "[$(AS)] External Loader Test Program"
	$(AS) $(ASFLAGS) $(MODULES_DIR)/test_external_loader.asm -o $@

# Assemble host bridge module
$(BUILD_DIR)/vm_host_bridge.o: $(SRC_DIR)/os/compat/vm_host_bridge.asm | $(BUILD_DIR)
	@echo "[$(AS)] Host Bridge Module"
	$(AS) $(ASFLAGS) $(SRC_DIR)/os/compat/vm_host_bridge.asm -o $@

# Assemble host networking bridge (in-memory services)
$(BUILD_DIR)/vm_host_net.o: $(SRC_DIR)/os/services/vm_host_net.asm | $(BUILD_DIR)
	@echo "[$(AS)] Host Networking Bridge (Services)"
	$(AS) $(ASFLAGS) $(SRC_DIR)/os/services/vm_host_net.asm -o $@

# Assemble monolithic test programs (standalone objects, not linked)
tests: $(TEST_OBJS)
	@echo "=== Test Programs Assembled Successfully ==="
	@echo "test_os_kernel.o:      $$(stat -c%s $(BUILD_DIR)/test_os_kernel.o) bytes"
	@echo "test_networked_vm.o:   $$(stat -c%s $(BUILD_DIR)/test_networked_vm.o) bytes"
	@echo "test_external_loader.o: $$(stat -c%s $(BUILD_DIR)/test_external_loader.o) bytes"

# Link modular executable
$(BUILD_DIR)/$(MODULAR_TARGET): $(MODULAR_OBJS)
	@echo "[$(LD)] Linking Modular $(MODULAR_TARGET)"
	$(LD) $(LDFLAGS) -o $@ $^
	@echo "Size: $$(stat -c%s $@) bytes"

# Clean build files
clean:
	rm -rf $(BUILD_DIR)

# Show file information
info: $(BUILD_DIR)/$(MODULAR_TARGET)
	@echo "=== Virtual ESP Modular Malware Info ==="
	@echo "File: $(BUILD_DIR)/$(MODULAR_TARGET)"
	@echo "Size: $$(stat -c%s $(BUILD_DIR)/$(MODULAR_TARGET)) bytes"
	@file $(BUILD_DIR)/$(MODULAR_TARGET)
	@echo ""
	@echo "=== Sections ==="
	@objdump -h $(BUILD_DIR)/$(MODULAR_TARGET)

# Assembly analysis
analyze: $(BUILD_DIR)/$(MODULAR_TARGET)
	@echo "=== Modular Disassembly ==="
	@objdump -d $(BUILD_DIR)/$(MODULAR_TARGET) | head -50

# Test the modular build
test: $(BUILD_DIR)/$(MODULAR_TARGET)
	@echo "=== Running Modular VM Test ==="
	@./$(BUILD_DIR)/$(MODULAR_TARGET)
	@echo "Test completed with exit code: $$?"

# Show module structure
modules:
	@echo "=== Virtual ESP Module Structure ==="
	@echo "Core Dispatcher: $(MODULES_DIR)/dispatcher_main.asm"
	@echo "VM State: $(UTIL_VM_STATE)"
	@echo "MOV Ops: $(OPCODE_MOV)"
	@echo "Arithmetic Ops: $(OPCODE_ARITH)"
	@echo "Configuration: $(CONFIG_ISA), $(CONFIG_VM)"

.PHONY: all modular clean info analyze test tests modules
