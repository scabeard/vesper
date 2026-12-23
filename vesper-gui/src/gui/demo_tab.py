"""
Vesper ESP GUI Live Demo Tab
Runs the actual Vesper VM runtime and demonstrations with live console output
"""

import os
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QGroupBox, QTextEdit, QPushButton,
    QLabel, QMessageBox
)
from PyQt6.QtCore import Qt, QProcess
from PyQt6.QtGui import QFont, QTextCursor


class DemoTab(QWidget):
    """Live Demo Tab - executes the real Vesper VM and demos"""

    def __init__(self):
        super().__init__()
        # Project root: vesper-gui/src/gui/demo_tab.py -> ../../..
        self.project_root = os.path.abspath(
            os.path.join(os.path.dirname(__file__), '..', '..', '..'))
        self.esp_dir = os.path.join(self.project_root, 'vesper-esp')
        self.process = QProcess(self)
        self.process.readyReadStandardOutput.connect(self.read_stdout)
        self.process.readyReadStandardError.connect(self.read_stderr)
        self.process.finished.connect(self.on_finished)
        self.init_ui()

    def init_ui(self):
        layout = QVBoxLayout()

        # --- Demo controls ---
        controls_group = QGroupBox("Live Demonstrations")
        controls_layout = QVBoxLayout()

        info = QLabel(
            "Run the actual Vesper ESP virtual machine. The modular runtime "
            "executes an embedded Vesper program on the custom 256-opcode "
            "ISA with live evasion detection.")
        info.setWordWrap(True)
        controls_layout.addWidget(info)

        btn_row = QHBoxLayout()
        self.run_vm_btn = QPushButton("Run Modular VM Runtime")
        self.run_vm_btn.clicked.connect(self.run_modular_vm)
        btn_row.addWidget(self.run_vm_btn)

        self.run_c_demo_btn = QPushButton("Run C Reference Demo")
        self.run_c_demo_btn.clicked.connect(self.run_c_demo)
        btn_row.addWidget(self.run_c_demo_btn)

        self.rebuild_btn = QPushButton("Rebuild VM (make)")
        self.rebuild_btn.clicked.connect(self.rebuild_vm)
        btn_row.addWidget(self.rebuild_btn)

        self.stats_btn = QPushButton("Project Statistics")
        self.stats_btn.clicked.connect(self.show_stats)
        btn_row.addWidget(self.stats_btn)

        controls_layout.addLayout(btn_row)
        controls_group.setLayout(controls_layout)
        layout.addWidget(controls_group)

        # --- Console output ---
        console_group = QGroupBox("Console Output")
        console_layout = QVBoxLayout()
        self.console = QTextEdit()
        self.console.setReadOnly(True)
        self.console.setFont(QFont("Monospace", 10))
        self.console.setStyleSheet(
            "background-color: #1e1e2e; color: #a6e3a1;")
        console_layout.addWidget(self.console)
        console_group.setLayout(console_layout)
        layout.addWidget(console_group)

        self.setLayout(layout)

    # ------------------------------------------------------------------
    # Process handling
    # ------------------------------------------------------------------
    def run_command(self, program, args, workdir):
        if self.process.state() != QProcess.ProcessState.NotRunning:
            QMessageBox.information(
                self, "Busy", "A demonstration is already running.")
            return
        self.console.clear()
        self.console.append(f"$ {program} {' '.join(args)}\n")
        self.process.setWorkingDirectory(workdir)
        self.process.start(program, args)
        if not self.process.waitForStarted(3000):
            self.console.append(
                f"[error] Could not start {program} - "
                "build the project first (Rebuild VM).")

    def read_stdout(self):
        data = bytes(self.process.readAllStandardOutput()).decode(
            'utf-8', errors='replace')
        self.console.moveCursor(QTextCursor.MoveOperation.End)
        self.console.insertPlainText(data)

    def read_stderr(self):
        data = bytes(self.process.readAllStandardError()).decode(
            'utf-8', errors='replace')
        self.console.moveCursor(QTextCursor.MoveOperation.End)
        self.console.insertPlainText(data)

    def on_finished(self, exit_code, _status):
        self.console.append(f"\n[process finished, exit code {exit_code}]")


    # ------------------------------------------------------------------
    # Demo actions
    # ------------------------------------------------------------------
    def run_modular_vm(self):
        binary = os.path.join(self.esp_dir, 'build', 'vesper-esp-modular')
        if not os.path.exists(binary):
            self.console.append(
                "[info] Modular VM not built yet - building with make...\n")
            self.run_command('make', [], self.esp_dir)
            self.process.waitForFinished(60000)
        self.run_command(binary, [], self.esp_dir)

    def run_c_demo(self):
        binary = os.path.join(self.esp_dir, 'demo', 'virtual_esp_demo')
        if not os.path.exists(binary):
            self.console.append("[info] Building C reference demo...\n")
            self.run_command(
                'gcc', ['-O2', '-o', 'virtual_esp_demo',
                        'virtual_esp_demo.c'],
                os.path.join(self.esp_dir, 'demo'))
            self.process.waitForFinished(60000)
        self.run_command(binary, [], os.path.join(self.esp_dir, 'demo'))

    def rebuild_vm(self):
        self.run_command('make', ['clean'], self.esp_dir)
        self.process.waitForFinished(60000)
        self.run_command('make', [], self.esp_dir)

    def show_stats(self):
        script = (
            "echo '=== Vesper ESP Project Statistics ==='; "
            "echo; echo 'Assembly modules:'; "
            "find src -name '*.asm' | wc -l; "
            "echo; echo 'Total assembly lines:'; "
            "cat $(find src -name '*.asm') | wc -l; "
            "echo; echo 'Object files built:'; "
            "ls build/*.o 2>/dev/null | wc -l; "
            "echo; echo 'Modular runtime:'; "
            "ls -la build/vesper-esp-modular 2>/dev/null || echo 'not built'"
        )
        self.run_command('sh', ['-c', script], self.esp_dir)
