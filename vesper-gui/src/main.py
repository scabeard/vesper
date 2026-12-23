#!/usr/bin/env python3
"""
Vesper ESP VM Malware Builder, Crypter, and Binder GUI
Main application entry point
"""

import sys
import os
from PyQt6.QtWidgets import QApplication, QMainWindow, QTabWidget, QMessageBox
from PyQt6.QtGui import QIcon, QGuiApplication
from PyQt6.QtCore import Qt, QThread, pyqtSignal

# Import our GUI modules
from gui.builder_tab import BuilderTab
from gui.crypter_tab import CrypterTab
from gui.binder_tab import BinderTab
from gui.demo_tab import DemoTab
from gui.toolkit_tab import ToolkitTab
from gui.status_bar import VesperStatusBar

class VesperGUI(QMainWindow):
    """Main Vesper ESP GUI Application"""
    
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Vesper ESP VM - Malware Builder, Crypter, and Binder")
        self.setGeometry(100, 100, 1200, 800)
        
        # Center the window
        self.center_window()
        
        # Set application icon (placeholder)
        # self.setWindowIcon(QIcon('assets/icon.png'))
        
        # Create central widget with tabs
        self.tabs = QTabWidget()
        self.tabs.setTabPosition(QTabWidget.TabPosition.North)
        self.tabs.setDocumentMode(True)
        self.tabs.setMovable(True)
        
        # Create tabs
        self.builder_tab = BuilderTab()
        self.crypter_tab = CrypterTab()
        self.binder_tab = BinderTab()
        self.toolkit_tab = ToolkitTab()
        self.demo_tab = DemoTab()

        # Add tabs to the main window
        self.tabs.addTab(self.builder_tab, "Builder")
        self.tabs.addTab(self.crypter_tab, "Crypter")
        self.tabs.addTab(self.binder_tab, "Binder")
        self.tabs.addTab(self.toolkit_tab, "Red/Blue Toolkit")
        self.tabs.addTab(self.demo_tab, "Live Demo")
        
        # Set central widget
        self.setCentralWidget(self.tabs)
        
        # Create status bar
        self.status_bar = VesperStatusBar()
        self.setStatusBar(self.status_bar)
        
        # Connect tab changes to update status
        self.tabs.currentChanged.connect(self.on_tab_changed)
        
        # Show initial status
        self.status_bar.show_status("Ready", "Vesper ESP VM GUI initialized")
    
    def center_window(self):
        """Center the window on the screen"""
        qr = self.frameGeometry()
        cp = QGuiApplication.primaryScreen().availableGeometry().center()
        qr.moveCenter(cp)
        self.move(qr.topLeft())
    
    def on_tab_changed(self, index):
        """Handle tab changes"""
        tab_name = self.tabs.tabText(index)
        self.status_bar.show_status("Tab Changed", f"Switched to {tab_name} tab")
    
    def closeEvent(self, event):
        """Handle application close event"""
        reply = QMessageBox.question(
            self, 
            'Exit Vesper ESP', 
            "Are you sure you want to exit?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No
        )
        
        if reply == QMessageBox.StandardButton.Yes:
            event.accept()
        else:
            event.ignore()

def main():
    """Main application entry point"""
    app = QApplication(sys.argv)
    
    # Set application information
    app.setApplicationName("Vesper ESP VM GUI")
    app.setApplicationVersion("1.0.0")
    app.setOrganizationName("Vesper ESP")
    app.setOrganizationDomain("vesper-esp.example.com")
    
    # Create and show main window
    window = VesperGUI()
    window.show()
    
    # Start the application
    sys.exit(app.exec())

if __name__ == '__main__':
    main()
