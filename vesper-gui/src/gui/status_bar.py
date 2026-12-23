"""
Vesper ESP GUI Status Bar
Provides status information and progress indicators
"""

from PyQt6.QtWidgets import QStatusBar, QLabel, QProgressBar
from PyQt6.QtCore import QTimer, QDateTime


class VesperStatusBar(QStatusBar):
    """Custom status bar for Vesper ESP GUI"""
    
    def __init__(self):
        super().__init__()
        self.init_ui()
    
    def init_ui(self):
        """Initialize the status bar UI"""
        # Create status label
        self.status_label = QLabel("Ready")
        self.status_label.setStyleSheet("font-weight: bold;")
        
        # Create message label
        self.message_label = QLabel("Vesper ESP VM GUI")
        self.message_label.setStyleSheet("color: #666;")
        
        # Create progress bar (hidden by default)
        self.progress_bar = QProgressBar()
        self.progress_bar.setMaximumWidth(200)
        self.progress_bar.setVisible(False)
        
        # Create clock label
        self.clock_label = QLabel()
        self.clock_label.setStyleSheet("color: #666; font-size: 11px;")
        
        # Add widgets to status bar
        self.addWidget(self.status_label, 1)
        self.addWidget(self.message_label, 2)
        self.addWidget(self.progress_bar)
        self.addPermanentWidget(self.clock_label)
        
        # Start clock timer
        self.clock_timer = QTimer()
        self.clock_timer.timeout.connect(self.update_clock)
        self.clock_timer.start(1000)  # Update every second
        
        # Initial clock update
        self.update_clock()
    
    def show_status(self, status, message=""):
        """Show status message"""
        self.status_label.setText(status)
        self.message_label.setText(message)
    
    def show_progress(self, value, maximum=100, message=""):
        """Show progress bar"""
        self.progress_bar.setVisible(True)
        self.progress_bar.setMaximum(maximum)
        self.progress_bar.setValue(value)
        
        if message:
            self.message_label.setText(message)
    
    def hide_progress(self):
        """Hide progress bar"""
        self.progress_bar.setVisible(False)
    
    def update_clock(self):
        """Update clock display"""
        current_time = QDateTime.currentDateTime()
        time_string = current_time.toString("yyyy-MM-dd HH:mm:ss")
        self.clock_label.setText(time_string)
    
    def show_error(self, message):
        """Show error message"""
        self.status_label.setText("Error")
        self.status_label.setStyleSheet("font-weight: bold; color: #d32f2f;")
        self.message_label.setText(message)
    
    def show_success(self, message):
        """Show success message"""
        self.status_label.setText("Success")
        self.status_label.setStyleSheet("font-weight: bold; color: #2e7d32;")
        self.message_label.setText(message)
    
    def show_info(self, message):
        """Show info message"""
        self.status_label.setText("Info")
        self.status_label.setStyleSheet("font-weight: bold; color: #1565c0;")
        self.message_label.setText(message)
    
    def clear_status(self):
        """Clear status and reset to ready state"""
        self.status_label.setText("Ready")
        self.status_label.setStyleSheet("font-weight: bold;")
        self.message_label.setText("Vesper ESP VM GUI")
        self.hide_progress()
