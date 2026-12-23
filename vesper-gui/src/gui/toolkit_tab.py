"""
Vesper ESP GUI Red/Blue Toolkit Tab
Runs the standard pentesting / blue-team tools (vesper_toolkit.py CLI)
with live console output. The same commands can be copied onto a lab
machine and run directly - the tab shows the exact CLI invocation.
"""

import os
import shlex
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QGroupBox, QTextEdit, QPushButton,
    QComboBox, QLabel, QLineEdit, QMessageBox, QFormLayout
)
from PyQt6.QtCore import QProcess
from PyQt6.QtGui import QFont, QTextCursor


class ToolkitTab(QWidget):
    """Red/Blue Toolkit Tab - standard pentesting tools for lab exercises"""

    # (label, subcommand, example arguments, red_side?)
    COMMANDS = [
        ("RED  - Host Discovery Sweep", "sweep",
         "192.168.56.0/24", True),
        ("RED  - Port Scan + Banner Grab", "scan",
         "192.168.56.101 --ports 1-1024", True),
        ("RED  - Hash Cracker (dictionary)", "crack",
         "5f4dcc3b5aa765d61d8327deb882cf99 wordlist.txt", True),
        ("RED  - HTTP Directory Brute-force", "dirbust",
         "http://192.168.56.101/ wordlist.txt --ext .php,.txt", True),
        ("RED  - Echo Connectivity Check", "echo-send",
         "192.168.56.101 4444 hello", True),
        ("BLUE - File Integrity Baseline", "fim-baseline",
         "/etc /tmp/fim-baseline.json", False),
        ("BLUE - File Integrity Check", "fim-check",
         "/etc /tmp/fim-baseline.json", False),
        ("BLUE - Auth Log Analysis (brute force)", "log-auth",
         "/var/log/auth.log", False),
        ("BLUE - Web Access Log Analysis", "log-web",
         "/var/log/apache2/access.log", False),
        ("BLUE - Hunt Vesper Artifacts", "hunt",
         "/home", False),
        ("BLUE - Listening Port Inventory", "ports",
         "--expect 22,80,443", False),
        ("BLUE - Process Inventory", "procs", "", False),
    ]

    def __init__(self):
        super().__init__()
        self.project_root = os.path.abspath(
            os.path.join(os.path.dirname(__file__), '..', '..'))
        self.toolkit = os.path.join(self.project_root, 'vesper_toolkit.py')
        self.process = QProcess(self)
        self.process.readyReadStandardOutput.connect(self.read_stdout)
        self.process.readyReadStandardError.connect(self.read_stderr)
        self.process.finished.connect(self.on_finished)
        self.init_ui()

    def init_ui(self):
        layout = QVBoxLayout()

        # --- Tool selection ---
        tool_group = QGroupBox("Red / Blue Lab Toolkit")
        tool_form = QFormLayout()

        info = QLabel(
            "Standard pentesting and defense tools that run against REAL "
            "hosts. The exact CLI command is shown so it can be copied "
            "onto a lab machine (only Python 3 required).")
        info.setWordWrap(True)
        tool_form.addRow(info)

        self.command_combo = QComboBox()
        for label, _sub, _args, _red in self.COMMANDS:
            self.command_combo.addItem(label)
        self.command_combo.currentIndexChanged.connect(self.on_command_changed)
        tool_form.addRow("Tool:", self.command_combo)

        self.args_edit = QLineEdit()
        self.args_edit.setPlaceholderText("Arguments for the selected tool...")
        self.args_edit.textChanged.connect(self.update_cli_label)
        tool_form.addRow("Arguments:", self.args_edit)

        self.cli_label = QLineEdit()
        self.cli_label.setReadOnly(True)
        self.cli_label.setPlaceholderText(
            "Exact CLI command (copy to lab machine)")
        tool_form.addRow("CLI:", self.cli_label)

        btn_row = QHBoxLayout()
        self.run_btn = QPushButton("Run Tool")
        self.run_btn.clicked.connect(self.run_tool)
        btn_row.addWidget(self.run_btn)
        self.stop_btn = QPushButton("Stop")
        self.stop_btn.clicked.connect(self.stop_tool)
        self.stop_btn.setEnabled(False)
        btn_row.addWidget(self.stop_btn)
        tool_form.addRow(btn_row)

        tool_group.setLayout(tool_form)
        layout.addWidget(tool_group)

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
        self.on_command_changed(0)

    # ------------------------------------------------------------------
    # Command handling
    # ------------------------------------------------------------------
    def on_command_changed(self, index):
        _label, _sub, example_args, _red = self.COMMANDS[index]
        self.args_edit.setText(example_args)
        self.update_cli_label()

    def current_command(self):
        _label, sub, _args, red = self.COMMANDS[
            self.command_combo.currentIndex()]
        try:
            extra = shlex.split(self.args_edit.text())
        except ValueError:
            extra = []
        return sub, extra, red

    def update_cli_label(self):
        sub, extra, _red = self.current_command()
        self.cli_label.setText(
            f"python3 vesper_toolkit.py {sub} {' '.join(extra)}")

    def run_tool(self):
        if self.process.state() != QProcess.ProcessState.NotRunning:
            QMessageBox.information(
                self, "Busy", "A tool is already running.")
            return
        sub, extra, red = self.current_command()
        color = "#f38ba8" if red else "#89b4fa"
        self.console.clear()
        self.console.append(
            f"$ python3 vesper_toolkit.py {sub} {' '.join(extra)}\n")
        self.console.append(
            f"<span style='color:{color}'>"
            f"--- {'RED TEAM' if red else 'BLUE TEAM'} tool ---</span>\n")
        self.process.setWorkingDirectory(self.project_root)
        self.process.start('python3', [self.toolkit, sub] + extra)
        if not self.process.waitForStarted(3000):
            self.console.append("[error] Could not start the toolkit.")
            return
        self.run_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)

    def stop_tool(self):
        if self.process.state() != QProcess.ProcessState.NotRunning:
            self.process.kill()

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
        self.run_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
