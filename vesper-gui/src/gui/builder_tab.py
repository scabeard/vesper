"""
Vesper ESP GUI Builder Tab
Main interface for Vesper assembly editing, VM building, and module management
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QSplitter, QGroupBox,
    QTextEdit, QPushButton, QComboBox, QLabel, QFileDialog,
    QMessageBox, QCheckBox, QSpinBox, QTabWidget, QListWidget,
    QListWidgetItem, QFormLayout, QFrame, QSizePolicy, QProgressBar,
    QLineEdit
)
from PyQt6.QtCore import Qt, pyqtSignal, QThread
from PyQt6.QtGui import QFont, QColor, QTextCharFormat, QTextCursor
from pygments import highlight
from pygments.lexers import get_lexer_by_name
from pygments.formatters import HtmlFormatter
import os
import json

from .vesper_highlighter import VesperHighlighter
from core.vm_builder import VesperVMBuilder
from core.opcode_definitions import OPCODE_DEFINITIONS


class BuildWorker(QThread):
    """Worker thread for VM building operations"""
    progress = pyqtSignal(int, str)
    finished = pyqtSignal(bool, str)
    
    def __init__(self, builder, source_code, output_path, options):
        super().__init__()
        self.builder = builder
        self.source_code = source_code
        self.output_path = output_path
        self.options = options
    
    def run(self):
        """Execute the build operation"""
        try:
            self.progress.emit(10, "Analyzing source code...")
            
            # Validate source code
            validation_result = self.builder.validate_source(self.source_code)
            if not validation_result.valid:
                self.finished.emit(False, f"Source validation failed: {validation_result.error}")
                return
            
            self.progress.emit(30, "Generating VM bytecode...")
            
            # Generate bytecode
            bytecode_result = self.builder.generate_bytecode(
                self.source_code,
                self.options
            )
            
            if not bytecode_result.success:
                self.finished.emit(False, f"Bytecode generation failed: {bytecode_result.error}")
                return

            # Surface assembler warnings and the full listing
            metadata = bytecode_result.metadata or {}
            for warning in metadata.get('warnings', []):
                self.progress.emit(45, f"warning: {warning}")
            listing = metadata.get('listing')
            if listing:
                self.progress.emit(50, "Assembly listing (address: bytes  source):")
                for line in listing.splitlines():
                    self.progress.emit(50, f"  {line}")
            self.progress.emit(
                55, f"Assembled {metadata.get('instruction_count', 0)} "
                    f"instructions, {metadata.get('bytecode_size', 0)} bytes "
                    f"(origin 0x{metadata.get('origin', 0):04X})")

            # Feed listing/labels through to the .map file generator
            self.options = dict(self.options)
            self.options['listing'] = listing
            self.options['labels'] = metadata.get('labels')

            self.progress.emit(60, "Compiling VM...")
            
            # Compile VM
            compile_result = self.builder.compile_vm(
                bytecode_result.bytecode,
                self.output_path,
                self.options
            )
            
            if not compile_result.success:
                self.finished.emit(False, f"VM compilation failed: {compile_result.error}")
                return
            
            self.progress.emit(90, "Generating output files...")
            
            # Generate additional files
            self.builder.generate_output_files(
                compile_result,
                self.output_path,
                self.options
            )
            
            self.progress.emit(100, "Build completed successfully!")
            self.finished.emit(True, f"VM built successfully: {self.output_path}")
            
        except Exception as e:
            self.finished.emit(False, f"Build error: {str(e)}")


class BuilderTab(QWidget):
    """Main Builder Tab for Vesper ESP VM"""
    
    def __init__(self):
        super().__init__()
        self.current_file = None
        self.init_ui()
        self.setup_highlighter()
        self.builder = VesperVMBuilder()
        
    def init_ui(self):
        """Initialize the Builder tab UI"""
        layout = QVBoxLayout()
        
        # Create main splitter
        splitter = QSplitter(Qt.Orientation.Horizontal)
        
        # Left panel: Editor and controls
        left_panel = self.create_left_panel()
        splitter.addWidget(left_panel)
        
        # Right panel: Memory visualization and modules
        right_panel = self.create_right_panel()
        splitter.addWidget(right_panel)
        
        # Set splitter sizes
        splitter.setSizes([600, 400])
        
        layout.addWidget(splitter)
        self.setLayout(layout)
    
    def create_left_panel(self):
        """Create the left panel with editor and controls"""
        panel = QWidget()
        layout = QVBoxLayout()
        
        # Toolbar
        toolbar = self.create_toolbar()
        layout.addLayout(toolbar)
        
        # Editor area
        editor_group = QGroupBox("Vesper Assembly Editor")
        editor_layout = QVBoxLayout()
        
        # Create editor
        self.editor = QTextEdit()
        self.editor.setFont(QFont("Courier New", 11))
        self.editor.setLineWrapMode(QTextEdit.LineWrapMode.NoWrap)
        self.editor.setTabStopDistance(40)  # 4 spaces
        
        # Sample Vesper assembly code - a real, runnable program.
        # Build as "VSP Binary (VM-loadable)" and run it on the actual VM:
        #   vesper-esp/build/vesper-esp-modular <output>.vspbin
        sample_code = """; Vesper ESP Assembly - runnable demo
; Computes V0 = 66 + 8 = 74, then halts.
; This assembles to the exact 12-byte demo program
; embedded in the VM runtime (dispatcher_main.asm).

section .text

start:
    mov v0, 66        ; 01 00 42 00   (R_IMM16)
    mov v1, 42        ; 01 01 2A 00
    add v0, 8         ; 05 00 08      (R_IMM8)
    halt              ; FF            -> V0 = 74

; More of the dialect (see VESPER_LANGUAGE_SPECIFICATION.md):
;   msg db "Hi", 0          ; data with label
;   buf db 16 dup(0)        ; repeated bytes
;   port dw 4444            ; 16-bit word
;   load v0, [msg]          ; memory operand
;   store [0x2000], v0      ; either operand order
;   mov v0, v1              ; register-to-register
;   jmp/jz/jnz start        ; branches resolve and execute on the VM
;   call fn / ret           ; subroutines via the VM stack
;   push v0 / pop v0        ; stack ops (also push_all/pop_all)
;   and/or/xor v0, 0xFF     ; logic ops (also not, shl, shr)
;   write_port v0           ; prints V1's low byte (port 0 = console)
;   syscall                 ; V0=call no: 1=putchar 2=print 3=time 4=rand
;   encode v0, [msg]        ; rotating-XOR region (V0=len, V1=key)
;   decode v0, [msg]        ; same transform - run twice to restore
;   junk / delay 10         ; timing-noise evasion (no state change)
;   aes_init v0             ; V0 = addr of 32-byte AES-256 key
;   aes_encrypt v0, [buf]   ; real AES-256-CBC, zero IV (V0 = len)
;   socket_create v0, 0     ; loopback socket (0=TCP 1=UDP 2=HTTP 3=DNS)
;   file_create v0, [name]  ; in-memory VFS (8 files x 256 bytes)
;   proc_create v0, [name]  ; virtual process; proc_enum prints table
"""
        
        self.editor.setText(sample_code)
        editor_layout.addWidget(self.editor)
        editor_group.setLayout(editor_layout)
        
        layout.addWidget(editor_group)
        
        # Build controls
        build_group = QGroupBox("Build Configuration")
        build_layout = QFormLayout()
        
        # Output format (the VM-loadable formats first: they are the only
        # ones the real VM runtime can load and execute)
        self.output_format = QComboBox()
        self.output_format.addItems(
            ["VSP Binary (VM-loadable)", "Self-Decrypting VSP (VM-loadable)",
             "Raw Binary", "Linux ELF", "Windows PE"])
        self.output_format.currentTextChanged.connect(self.on_format_changed)
        build_layout.addRow("Output Format:", self.output_format)

        # Rotating-XOR key for the self-decrypting format (core.packer)
        self.pack_key_edit = QLineEdit()
        self.pack_key_edit.setPlaceholderText("0xDEADBEEF (VM/crypter default)")
        self.pack_key_edit.setEnabled(False)
        build_layout.addRow("Pack Key:", self.pack_key_edit)
        
        # Optimization level
        self.optimization = QComboBox()
        self.optimization.addItems(["None", "Basic", "Advanced", "Aggressive"])
        build_layout.addRow("Optimization:", self.optimization)
        
        # Debug info
        self.debug_info = QCheckBox("Include Debug Information")
        self.debug_info.setChecked(True)
        build_layout.addRow("", self.debug_info)
        
        # VM features
        self.enable_crypto = QCheckBox("Enable VM Encryption")
        self.enable_obfuscation = QCheckBox("Enable Code Obfuscation")
        self.enable_antidebug = QCheckBox("Enable Anti-Debug")
        
        build_layout.addRow("", self.enable_crypto)
        build_layout.addRow("", self.enable_obfuscation)
        build_layout.addRow("", self.enable_antidebug)
        
        build_group.setLayout(build_layout)
        layout.addWidget(build_group)
        
        # Build buttons
        button_layout = QHBoxLayout()
        
        self.build_btn = QPushButton("Build VM")
        self.build_btn.clicked.connect(self.build_vm)
        
        self.validate_btn = QPushButton("Validate")
        self.validate_btn.clicked.connect(self.validate_source)
        
        self.clear_btn = QPushButton("Clear Output")
        self.clear_btn.clicked.connect(self.clear_output)
        
        button_layout.addWidget(self.build_btn)
        button_layout.addWidget(self.validate_btn)
        button_layout.addWidget(self.clear_btn)
        button_layout.addStretch()
        
        layout.addLayout(button_layout)
        
        # Output area
        output_group = QGroupBox("Build Output")
        output_layout = QVBoxLayout()
        
        self.output_text = QTextEdit()
        self.output_text.setFont(QFont("Courier New", 10))
        self.output_text.setReadOnly(True)
        self.output_text.setMaximumHeight(150)
        
        output_layout.addWidget(self.output_text)
        output_group.setLayout(output_layout)
        layout.addWidget(output_group)
        
        layout.addStretch()
        panel.setLayout(layout)
        return panel
    
    def create_right_panel(self):
        """Create the right panel with memory visualization and modules"""
        panel = QTabWidget()
        
        # Memory visualization tab
        memory_tab = self.create_memory_tab()
        panel.addTab(memory_tab, "Memory Layout")
        
        # Module selection tab
        modules_tab = self.create_modules_tab()
        panel.addTab(modules_tab, "Modules")
        
        # Opcode reference tab
        opcodes_tab = self.create_opcodes_tab()
        panel.addTab(opcodes_tab, "Opcodes")
        
        return panel
    
    def create_toolbar(self):
        """Create the editor toolbar"""
        layout = QHBoxLayout()
        
        self.open_btn = QPushButton("Open")
        self.open_btn.clicked.connect(self.open_file)
        
        self.save_btn = QPushButton("Save")
        self.save_btn.clicked.connect(self.save_file)
        
        self.save_as_btn = QPushButton("Save As...")
        self.save_as_btn.clicked.connect(self.save_file_as)
        
        self.syntax_check_btn = QPushButton("Syntax Check")
        self.syntax_check_btn.clicked.connect(self.syntax_check)
        
        layout.addWidget(self.open_btn)
        layout.addWidget(self.save_btn)
        layout.addWidget(self.save_as_btn)
        layout.addStretch()

        # Examples curriculum loader (examples/ at the repo root)
        self.example_combo = QComboBox()
        self.example_combo.addItem("Load Example...")
        examples_dir = self._examples_dir()
        if examples_dir:
            for name in sorted(os.listdir(examples_dir)):
                if name.endswith('.vsp'):
                    self.example_combo.addItem(name)
        self.example_combo.activated.connect(self.load_example)

        layout.addWidget(self.example_combo)
        layout.addWidget(self.syntax_check_btn)

        return layout

    @staticmethod
    def _examples_dir():
        """examples/ directory at the repository root (None if absent)."""
        path = os.path.normpath(os.path.join(
            os.path.dirname(__file__), '..', '..', '..', 'examples'))
        return path if os.path.isdir(path) else None

    def load_example(self, index):
        """Load an example program from examples/ into the editor"""
        if index <= 0:
            return
        examples_dir = self._examples_dir()
        if not examples_dir:
            return
        path = os.path.join(examples_dir, self.example_combo.currentText())
        try:
            with open(path, 'r') as f:
                self.editor.setText(f.read())
            self.current_file = path
            self.output_text.append(f"Loaded example: {path}")
        except OSError as e:
            QMessageBox.critical(
                self, "Error", f"Failed to load example: {str(e)}")

    def on_format_changed(self, text):
        """The pack key only applies to the self-decrypting format"""
        self.pack_key_edit.setEnabled(
            text == "Self-Decrypting VSP (VM-loadable)")
    
    def create_memory_tab(self):
        """Create memory layout visualization tab"""
        widget = QWidget()
        layout = QVBoxLayout()
        
        # Memory visualization
        memory_group = QGroupBox("64KB VM Memory Layout")
        memory_layout = QVBoxLayout()
        
        # Create memory visualization widget
        self.memory_view = MemoryVisualizationWidget()
        memory_layout.addWidget(self.memory_view)
        
        # Memory statistics
        stats_layout = QHBoxLayout()
        
        self.rom_usage = QLabel("ROM: 0%")
        self.heap_usage = QLabel("Heap: 0%")
        self.stack_usage = QLabel("Stack: 0%")
        
        stats_layout.addWidget(self.rom_usage)
        stats_layout.addWidget(self.heap_usage)
        stats_layout.addWidget(self.stack_usage)
        stats_layout.addStretch()
        
        memory_layout.addLayout(stats_layout)
        memory_group.setLayout(memory_layout)
        
        layout.addWidget(memory_group)
        widget.setLayout(layout)
        return widget
    
    def create_modules_tab(self):
        """Create module selection tab"""
        widget = QWidget()
        layout = QVBoxLayout()
        
        # Available modules list
        modules_group = QGroupBox("Available VM Modules")
        modules_layout = QVBoxLayout()
        
        self.modules_list = QListWidget()
        self.modules_list.setSelectionMode(QListWidget.SelectionMode.MultiSelection)
        
        # Sample modules
        modules = [
            "Basic Arithmetic", "String Operations", "Memory Management",
            "File I/O", "Network Operations", "Cryptography", "Anti-Analysis"
        ]
        
        for module in modules:
            item = QListWidgetItem(module)
            self.modules_list.addItem(item)
        
        modules_layout.addWidget(self.modules_list)
        
        # Module info
        info_layout = QHBoxLayout()
        
        self.module_info = QTextEdit()
        self.module_info.setReadOnly(True)
        self.module_info.setMaximumHeight(100)
        self.module_info.setText("Select modules to include in your VM...")
        
        info_layout.addWidget(self.module_info)
        
        modules_layout.addLayout(info_layout)
        modules_group.setLayout(modules_layout)
        
        layout.addWidget(modules_group)
        widget.setLayout(layout)
        return widget
    
    def create_opcodes_tab(self):
        """Create opcode reference tab"""
        widget = QWidget()
        layout = QVBoxLayout()
        
        # Opcode search
        search_layout = QHBoxLayout()
        self.opcode_search = QTextEdit()
        self.opcode_search.setMaximumHeight(30)
        self.opcode_search.setPlaceholderText("Search opcodes...")
        
        self.search_btn = QPushButton("Search")
        self.search_btn.clicked.connect(self.search_opcodes)
        
        search_layout.addWidget(self.opcode_search)
        search_layout.addWidget(self.search_btn)
        
        layout.addLayout(search_layout)
        
        # Opcode list
        self.opcodes_list = QListWidget()
        
        # Opcodes from the shared ISA spec (mirrors the real VM), with
        # implementation status so users know what the VM executes today
        for opcode, definition in OPCODE_DEFINITIONS.items():
            status = "" if definition.get('implemented') else "  [planned]"
            item = QListWidgetItem(
                f"{opcode:02X}h - {definition['name']}{status}")
            self.opcodes_list.addItem(item)
        
        layout.addWidget(self.opcodes_list)
        
        widget.setLayout(layout)
        return widget
    
    def setup_highlighter(self):
        """Setup syntax highlighting for the editor"""
        self.highlighter = VesperHighlighter(self.editor.document())
    
    def open_file(self):
        """Open a Vesper assembly file"""
        filename, _ = QFileDialog.getOpenFileName(
            self, "Open Vesper File", "", "Vesper Files (*.vsp *.asm);;All Files (*)"
        )
        
        if filename:
            try:
                with open(filename, 'r') as f:
                    content = f.read()
                    self.editor.setText(content)
                    self.current_file = filename
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to open file: {str(e)}")

    def save_file(self):
        """Save to the current file (prompts for a name if none yet)"""
        if self.current_file:
            self._write_file(self.current_file)
        else:
            self.save_file_as()

    def save_file_as(self):
        """Save file as..."""
        filename, _ = QFileDialog.getSaveFileName(
            self, "Save Vesper File", "", "Vesper Files (*.vsp);;All Files (*)"
        )
        if filename:
            self._write_file(filename)

    def _write_file(self, filename):
        try:
            with open(filename, 'w') as f:
                f.write(self.editor.toPlainText())
            self.current_file = filename
            self.output_text.append(f"Saved: {filename}")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to save file: {str(e)}")
    
    def syntax_check(self):
        """Perform syntax checking"""
        source = self.editor.toPlainText()
        result = self.builder.validate_source(source)
        
        if result.valid:
            self.output_text.append("✓ Syntax check passed")
            for warning in result.warnings or []:
                self.output_text.append(f"  warning: {warning}")
        else:
            self.output_text.append(f"✗ Syntax error: {result.error}")
    
    def validate_source(self):
        """Validate the source code"""
        source = self.editor.toPlainText()
        result = self.builder.validate_source(source)
        
        if result.valid:
            QMessageBox.information(self, "Validation", "Source code is valid!")
        else:
            QMessageBox.critical(self, "Validation Error", f"Invalid source: {result.error}")
    
    def build_vm(self):
        """Build the VM from source code"""
        source = self.editor.toPlainText()
        
        if not source.strip():
            QMessageBox.warning(self, "Warning", "Source code is empty!")
            return
        
        # Get output path
        output_path, _ = QFileDialog.getSaveFileName(
            self, "Save VM", "", "Executable Files (*)"
        )
        
        if not output_path:
            return
        
        # Rotating-XOR key for the self-decrypting format
        pack_key = None
        if self.output_format.currentText() == \
                "Self-Decrypting VSP (VM-loadable)":
            key_text = self.pack_key_edit.text().strip()
            if key_text:
                try:
                    pack_key = int(key_text, 0)
                    if not 0 < pack_key <= 0xFFFFFFFF:
                        raise ValueError("out of range")
                except ValueError:
                    QMessageBox.warning(
                        self, "Invalid Pack Key",
                        "Pack key must be a nonzero 32-bit value, "
                        "e.g. 0xDEADBEEF (leave empty for the default).")
                    return

        # Collect build options
        options = {
            'output_format': self.output_format.currentText(),
            'optimization': self.optimization.currentText(),
            'debug_info': self.debug_info.isChecked(),
            'enable_crypto': self.enable_crypto.isChecked(),
            'enable_obfuscation': self.enable_obfuscation.isChecked(),
            'enable_antidebug': self.enable_antidebug.isChecked(),
            'pack_key': pack_key,
            'selected_modules': [item.text() for item in self.modules_list.selectedItems()]
        }
        
        # Start build process
        self._last_output_path = output_path
        self.build_worker = BuildWorker(self.builder, source, output_path, options)
        self.build_worker.progress.connect(self.update_build_progress)
        self.build_worker.finished.connect(self.build_finished)
        self.build_worker.start()
        
        self.build_btn.setEnabled(False)
        self.output_text.append("Building VM...")
    
    def update_build_progress(self, progress, message):
        """Update build progress"""
        self.output_text.append(f"[{progress}%] {message}")
    
    def build_finished(self, success, message):
        """Handle build completion"""
        self.build_btn.setEnabled(True)
        
        if success:
            if "VM-loadable" in self.output_format.currentText():
                self.output_text.append(
                    "Run it on the real VM:\n"
                    f"  vesper-esp/build/vesper-esp-modular "
                    f"{getattr(self, '_last_output_path', '<output>')}")
            QMessageBox.information(self, "Build Complete", message)
        else:
            QMessageBox.critical(self, "Build Failed", message)
    
    def clear_output(self):
        """Clear the output window"""
        self.output_text.clear()
    
    def search_opcodes(self):
        """Search opcodes"""
        query = self.opcode_search.toPlainText().lower()
        if not query:
            return
        
        # Simple search implementation
        for i in range(self.opcodes_list.count()):
            item = self.opcodes_list.item(i)
            if query in item.text().lower():
                item.setSelected(True)
            else:
                item.setSelected(False)


class MemoryVisualizationWidget(QWidget):
    """Widget to visualize VM memory layout"""
    
    def __init__(self):
        super().__init__()
        self.init_ui()
    
    def init_ui(self):
        """Initialize memory visualization"""
        layout = QVBoxLayout()
        
        # Create memory bars
        self.rom_bar = self.create_memory_bar("ROM (0x0000-0x3FFF)", QColor("#4CAF50"))
        self.heap_bar = self.create_memory_bar("Heap (0x4000-0x7FFF)", QColor("#2196F3"))
        self.stack_bar = self.create_memory_bar("Stack (0x8000-0xBFFF)", QColor("#FF9800"))
        self.tools_bar = self.create_memory_bar("Tools (0xC000-0xFFFF)", QColor("#9C27B0"))
        
        layout.addWidget(self.rom_bar['label'])
        layout.addWidget(self.rom_bar['bar'])
        layout.addWidget(self.heap_bar['label'])
        layout.addWidget(self.heap_bar['bar'])
        layout.addWidget(self.stack_bar['label'])
        layout.addWidget(self.stack_bar['bar'])
        layout.addWidget(self.tools_bar['label'])
        layout.addWidget(self.tools_bar['bar'])
        
        self.setLayout(layout)
    
    def create_memory_bar(self, name, color):
        """Create a memory usage bar"""
        bar = QProgressBar()
        bar.setRange(0, 100)
        bar.setValue(0)
        bar.setTextVisible(True)
        bar.setStyleSheet(f"""
            QProgressBar {{
                border: 1px solid #ccc;
                border-radius: 3px;
                text-align: center;
            }}
            QProgressBar::chunk {{
                background-color: {color.name()};
                width: 10px;
            }}
        """)
        
        label = QLabel(name)
        label.setStyleSheet("font-weight: bold;")
        
        return {'label': label, 'bar': bar}
    
    def update_usage(self, rom=0, heap=0, stack=0, tools=0):
        """Update memory usage bars"""
        self.rom_bar['bar'].setValue(rom)
        self.heap_bar['bar'].setValue(heap)
        self.stack_bar['bar'].setValue(stack)
        self.tools_bar['bar'].setValue(tools)
