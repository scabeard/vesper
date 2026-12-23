"""
Vesper ESP GUI Binder Tab
Interface for binding VM payloads into carrier files
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QGroupBox, QTextEdit, QPushButton,
    QComboBox, QLabel, QFileDialog, QMessageBox, QCheckBox, QLineEdit,
    QFormLayout, QProgressBar
)
from PyQt6.QtCore import Qt, pyqtSignal, QThread
from PyQt6.QtGui import QFont

from core.binder import VesperBinder, BindMethod


class BindWorker(QThread):
    """Worker thread for bind operations"""
    finished = pyqtSignal(bool, str)

    def __init__(self, binder, carrier, payload, output, method, key):
        super().__init__()
        self.binder = binder
        self.carrier = carrier
        self.payload = payload
        self.output = output
        self.method = method
        self.key = key

    def run(self):
        result = self.binder.bind(
            self.carrier, self.payload, self.output, self.method, self.key)
        if result.success:
            m = result.metadata
            self.finished.emit(True, (
                f"Bound {m['payload_size']} bytes into {m['carrier_size']}-byte "
                f"carrier ({m['output_size']} bytes total) [{m['method']}] "
                f"-> {result.output_path}"))
        else:
            self.finished.emit(False, f"Bind error: {result.error}")


class BinderTab(QWidget):
    """Binder Tab for payload/carrier binding"""

    METHODS = [
        ("Append (payload + VSPBIND trailer)", BindMethod.APPEND),
        ("XOR-Wrapped (rotating XOR + trailer)", BindMethod.XOR_WRAPPED),
        ("Steganographic (key schedule + trailer)", BindMethod.STEGANO),
    ]

    def __init__(self):
        super().__init__()
        self.binder = VesperBinder()
        self.worker = None
        self.init_ui()

    def init_ui(self):
        layout = QVBoxLayout()

        # --- Carrier / payload group ---
        files_group = QGroupBox("Carrier and Payload")
        files_form = QFormLayout()

        self.carrier_edit = QLineEdit()
        self.carrier_edit.setPlaceholderText(
            "Select carrier program (e.g. the VM runtime or an image)...")
        carrier_browse = QPushButton("Browse...")
        carrier_browse.clicked.connect(self.browse_carrier)
        carrier_row = QHBoxLayout()
        carrier_row.addWidget(self.carrier_edit)
        carrier_row.addWidget(carrier_browse)
        files_form.addRow("Carrier File:", carrier_row)

        self.payload_edit = QLineEdit()
        self.payload_edit.setPlaceholderText(
            "Select payload (e.g. a .vsp program or encrypted blob)...")
        payload_browse = QPushButton("Browse...")
        payload_browse.clicked.connect(self.browse_payload)
        payload_row = QHBoxLayout()
        payload_row.addWidget(self.payload_edit)
        payload_row.addWidget(payload_browse)
        files_form.addRow("Payload File:", payload_row)

        self.output_edit = QLineEdit()
        self.output_edit.setPlaceholderText("Select bound output file...")
        output_browse = QPushButton("Browse...")
        output_browse.clicked.connect(self.browse_output)
        output_row = QHBoxLayout()
        output_row.addWidget(self.output_edit)
        output_row.addWidget(output_browse)
        files_form.addRow("Output File:", output_row)

        files_group.setLayout(files_form)
        layout.addWidget(files_group)

        # --- Binding settings group ---
        settings_group = QGroupBox("Binding Settings")
        settings_form = QFormLayout()

        self.method_combo = QComboBox()
        for label, _m in self.METHODS:
            self.method_combo.addItem(label)
        settings_form.addRow("Method:", self.method_combo)

        self.key_edit = QLineEdit()
        self.key_edit.setPlaceholderText(
            "Hex key for XOR/stegano methods (optional)")
        settings_form.addRow("Key:", self.key_edit)

        settings_group.setLayout(settings_form)
        layout.addWidget(settings_group)

        # --- Actions ---
        actions_row = QHBoxLayout()
        self.bind_btn = QPushButton("Bind Payload")
        self.bind_btn.clicked.connect(self.run_bind)
        actions_row.addWidget(self.bind_btn)

        self.inspect_btn = QPushButton("Inspect Bound File")
        self.inspect_btn.clicked.connect(self.run_inspect)
        actions_row.addWidget(self.inspect_btn)

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setVisible(False)
        actions_row.addWidget(self.progress)
        layout.addLayout(actions_row)

        # --- Log output ---
        self.log = QTextEdit()
        self.log.setReadOnly(True)
        self.log.setFont(QFont("Monospace", 9))
        self.log.setMaximumHeight(160)
        layout.addWidget(self.log)

        layout.addStretch()
        self.setLayout(layout)

    # ------------------------------------------------------------------
    # UI helpers
    # ------------------------------------------------------------------
    def browse_carrier(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select Carrier File")
        if path:
            self.carrier_edit.setText(path)
            if not self.output_edit.text():
                self.output_edit.setText(path + ".bound")

    def browse_payload(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select Payload File")
        if path:
            self.payload_edit.setText(path)

    def browse_output(self):
        path, _ = QFileDialog.getSaveFileName(self, "Select Output File")
        if path:
            self.output_edit.setText(path)

    def get_key(self):
        text = self.key_edit.text().strip()
        if not text:
            return None
        try:
            return bytes.fromhex(text)
        except ValueError:
            raise ValueError("Key must be hexadecimal (e.g. deadbeef)")

    def run_bind(self):
        try:
            key = self.get_key()
        except ValueError as e:
            QMessageBox.warning(self, "Invalid Key", str(e))
            return

        carrier = self.carrier_edit.text().strip()
        payload = self.payload_edit.text().strip()
        output = self.output_edit.text().strip()
        if not carrier or not payload or not output:
            QMessageBox.warning(
                self, "Missing Files",
                "Please select carrier, payload, and output files.")
            return

        method = self.METHODS[self.method_combo.currentIndex()][1]
        self.progress.setVisible(True)
        self.bind_btn.setEnabled(False)
        self.log.append(f"Binding {payload} into {carrier}...")

        self.worker = BindWorker(
            self.binder, carrier, payload, output, method, key)
        self.worker.finished.connect(self.on_bind_finished)
        self.worker.start()

    def on_bind_finished(self, success, message):
        self.progress.setVisible(False)
        self.bind_btn.setEnabled(True)
        self.log.append(message)
        if not success:
            QMessageBox.critical(self, "Binder Error", message)

    def run_inspect(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select Bound File")
        if not path:
            return
        try:
            info = self.binder.inspect(path)
        except OSError as e:
            QMessageBox.critical(self, "Inspect Error", str(e))
            return
        if info.get('bound'):
            self.log.append(
                f"Bound file: method={info['method']}, "
                f"payload at offset {info['payload_offset']} "
                f"({info['payload_size']} bytes), "
                f"sha256 ok: {info['payload_sha256_ok']}")
        else:
            self.log.append(
                f"Not a bound file: {info.get('error', 'unknown format')}")
