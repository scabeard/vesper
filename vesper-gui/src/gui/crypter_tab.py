"""
Vesper ESP GUI Crypter Tab
Interface for payload encryption, obfuscation, and polymorphic mutation
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QGroupBox, QTextEdit, QPushButton,
    QComboBox, QLabel, QFileDialog, QMessageBox, QCheckBox, QLineEdit,
    QFormLayout, QProgressBar
)
from PyQt6.QtCore import Qt, pyqtSignal, QThread
from PyQt6.QtGui import QFont

from core.crypter import VesperCrypter, EncryptionAlgorithm


class CryptWorker(QThread):
    """Worker thread for encryption operations"""
    finished = pyqtSignal(bool, str)

    def __init__(self, crypter, input_path, output_path, key,
                 algorithm, decrypt, polymorphic):
        super().__init__()
        self.crypter = crypter
        self.input_path = input_path
        self.output_path = output_path
        self.key = key
        self.algorithm = algorithm
        self.decrypt = decrypt
        self.polymorphic = polymorphic

    def run(self):
        result = self.crypter.crypt_file(
            self.input_path, self.output_path, self.key,
            self.algorithm, decrypt=self.decrypt,
            polymorphic=self.polymorphic)
        if result.success:
            m = result.metadata
            self.finished.emit(True, (
                f"{m['mode'].title()}ion complete: "
                f"{m['input_size']} -> {m['output_size']} bytes "
                f"[{m['algorithm']}] -> {m['output_path']}"))
        else:
            self.finished.emit(False, f"Crypto error: {result.error}")


class CrypterTab(QWidget):
    """Crypter Tab for payload encryption and obfuscation"""

    ALGORITHMS = [
        ("Rotating XOR (VM-native, vm_gsocket_encrypt_data)",
         EncryptionAlgorithm.XOR_ROT),
        ("AES-256-CBC", EncryptionAlgorithm.AES_256),
        ("RC4 Stream Cipher", EncryptionAlgorithm.RC4),
        ("Steganographic XOR (key schedule)", EncryptionAlgorithm.STEGANO_XOR),
    ]

    def __init__(self):
        super().__init__()
        self.crypter = VesperCrypter()
        self.worker = None
        self.init_ui()

    def init_ui(self):
        layout = QVBoxLayout()

        # --- File selection group ---
        files_group = QGroupBox("Input / Output")
        files_form = QFormLayout()

        self.input_edit = QLineEdit()
        self.input_edit.setPlaceholderText("Select payload file...")
        input_browse = QPushButton("Browse...")
        input_browse.clicked.connect(self.browse_input)
        input_row = QHBoxLayout()
        input_row.addWidget(self.input_edit)
        input_row.addWidget(input_browse)
        files_form.addRow("Input File:", input_row)

        self.output_edit = QLineEdit()
        self.output_edit.setPlaceholderText("Select output file...")
        output_browse = QPushButton("Browse...")
        output_browse.clicked.connect(self.browse_output)
        output_row = QHBoxLayout()
        output_row.addWidget(self.output_edit)
        output_row.addWidget(output_browse)
        files_form.addRow("Output File:", output_row)

        files_group.setLayout(files_form)
        layout.addWidget(files_group)

        # --- Encryption settings group ---
        settings_group = QGroupBox("Encryption Settings")
        settings_form = QFormLayout()

        self.algorithm_combo = QComboBox()
        for label, _alg in self.ALGORITHMS:
            self.algorithm_combo.addItem(label)
        settings_form.addRow("Algorithm:", self.algorithm_combo)

        self.key_edit = QLineEdit()
        self.key_edit.setPlaceholderText("Hex key (leave empty for VM default)")
        key_row = QHBoxLayout()
        key_row.addWidget(self.key_edit)
        gen_key_btn = QPushButton("Generate Key")
        gen_key_btn.clicked.connect(self.generate_key)
        key_row.addWidget(gen_key_btn)
        settings_form.addRow("Key:", key_row)

        self.poly_check = QCheckBox(
            "Polymorphic junk header (mirrors VM JUNK opcode 0x85)")
        settings_form.addRow(self.poly_check)

        settings_group.setLayout(settings_form)
        layout.addWidget(settings_group)

        # --- Actions ---
        actions_row = QHBoxLayout()
        self.encrypt_btn = QPushButton("Encrypt")
        self.encrypt_btn.clicked.connect(lambda: self.run_crypt(decrypt=False))
        actions_row.addWidget(self.encrypt_btn)

        self.decrypt_btn = QPushButton("Decrypt")
        self.decrypt_btn.clicked.connect(lambda: self.run_crypt(decrypt=True))
        actions_row.addWidget(self.decrypt_btn)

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
    def browse_input(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select Payload File")
        if path:
            self.input_edit.setText(path)
            if not self.output_edit.text():
                self.output_edit.setText(path + ".enc")

    def browse_output(self):
        path, _ = QFileDialog.getSaveFileName(self, "Select Output File")
        if path:
            self.output_edit.setText(path)

    def generate_key(self):
        algorithm = self.ALGORITHMS[self.algorithm_combo.currentIndex()][1]
        key = self.crypter.generate_key(algorithm)
        self.key_edit.setText(key.hex())
        self.log.append(f"Generated {len(key)}-byte key for {algorithm.value}")

    def get_key(self):
        text = self.key_edit.text().strip()
        if not text:
            return self.crypter.DEFAULT_KEY.to_bytes(4, 'big')
        try:
            return bytes.fromhex(text)
        except ValueError:
            raise ValueError("Key must be hexadecimal (e.g. deadbeef)")

    def run_crypt(self, decrypt):
        try:
            key = self.get_key()
        except ValueError as e:
            QMessageBox.warning(self, "Invalid Key", str(e))
            return

        input_path = self.input_edit.text().strip()
        output_path = self.output_edit.text().strip()
        if not input_path or not output_path:
            QMessageBox.warning(
                self, "Missing Files",
                "Please select both input and output files.")
            return

        algorithm = self.ALGORITHMS[self.algorithm_combo.currentIndex()][1]
        self.progress.setVisible(True)
        self.encrypt_btn.setEnabled(False)
        self.decrypt_btn.setEnabled(False)
        self.log.append(
            f"Starting {'decryption' if decrypt else 'encryption'} "
            f"of {input_path}...")

        self.worker = CryptWorker(
            self.crypter, input_path, output_path, key, algorithm,
            decrypt, self.poly_check.isChecked())
        self.worker.finished.connect(self.on_crypt_finished)
        self.worker.start()

    def on_crypt_finished(self, success, message):
        self.progress.setVisible(False)
        self.encrypt_btn.setEnabled(True)
        self.decrypt_btn.setEnabled(True)
        self.log.append(message)
        if not success:
            QMessageBox.critical(self, "Crypter Error", message)
