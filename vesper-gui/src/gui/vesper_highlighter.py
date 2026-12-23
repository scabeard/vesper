"""
Vesper ESP Assembly Syntax Highlighter
Provides syntax highlighting for Vesper assembly code in the editor
"""

from PyQt6.QtGui import QSyntaxHighlighter, QTextCharFormat, QColor, QFont
from PyQt6.QtCore import QRegularExpression


class VesperHighlighter(QSyntaxHighlighter):
    """Syntax highlighter for Vesper ESP assembly language"""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.highlighting_rules = []
        self.init_highlighting_rules()
    
    def init_highlighting_rules(self):
        """Initialize syntax highlighting rules"""
        
        # Keywords (opcodes)
        keyword_format = QTextCharFormat()
        keyword_format.setForeground(QColor("#d73a49"))  # Red
        keyword_format.setFontWeight(QFont.Weight.Bold)
        
        keywords = [
            'mov', 'add', 'sub', 'mul', 'div', 'mod', 'and', 'or', 'xor', 'not',
            'shl', 'shr', 'cmp', 'jmp', 'je', 'jne', 'jl', 'jg', 'jle', 'jge',
            'call', 'ret', 'push', 'pop', 'syscall', 'int', 'nop', 'halt',
            'section', 'db', 'dw', 'dd', 'equ', 'times'
        ]
        
        for keyword in keywords:
            pattern = QRegularExpression(f"\\b{keyword}\\b", QRegularExpression.PatternOption.CaseInsensitiveOption)
            self.highlighting_rules.append((pattern, keyword_format))
        
        # Registers
        register_format = QTextCharFormat()
        register_format.setForeground(QColor("#005cc5"))  # Blue
        register_format.setFontWeight(QFont.Weight.Bold)
        
        registers = [
            'r0', 'r1', 'r2', 'r3', 'r4', 'r5', 'r6', 'r7', 'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15',
            'sp', 'bp', 'ip', 'flags'
        ]
        
        for register in registers:
            pattern = QRegularExpression(f"\\b{register}\\b", QRegularExpression.PatternOption.CaseInsensitiveOption)
            self.highlighting_rules.append((pattern, register_format))
        
        # Section headers
        section_format = QTextCharFormat()
        section_format.setForeground(QColor("#6f42c1"))  # Purple
        section_format.setFontWeight(QFont.Weight.Bold)
        
        section_pattern = QRegularExpression(r"section\s+\.[a-zA-Z_]+")
        self.highlighting_rules.append((section_pattern, section_format))
        
        # Numbers (hex, decimal, binary)
        number_format = QTextCharFormat()
        number_format.setForeground(QColor("#0086b3"))  # Cyan
        
        # Hex numbers (0x123, 123h, $123)
        hex_pattern = QRegularExpression(r"0x[0-9a-fA-F]+|[0-9a-fA-F]+h|\$[0-9a-fA-F]+")
        self.highlighting_rules.append((hex_pattern, number_format))
        
        # Decimal numbers
        decimal_pattern = QRegularExpression(r"\b\d+\b")
        self.highlighting_rules.append((decimal_pattern, number_format))
        
        # Binary numbers
        binary_pattern = QRegularExpression(r"[01]+b")
        self.highlighting_rules.append((binary_pattern, number_format))
        
        # Strings
        string_format = QTextCharFormat()
        string_format.setForeground(QColor("#032f62"))  # Dark blue
        
        string_pattern = QRegularExpression(r'"[^"]*"|\'[^\']*\'')
        self.highlighting_rules.append((string_pattern, string_format))
        
        # Comments
        comment_format = QTextCharFormat()
        comment_format.setForeground(QColor("#6a737d"))  # Gray
        comment_format.setFontItalic(True)
        
        comment_pattern = QRegularExpression(r";.*$")
        self.highlighting_rules.append((comment_pattern, comment_format))
        
        # Directives
        directive_format = QTextCharFormat()
        directive_format.setForeground(QColor("#e36690"))  # Pink
        
        directives = ['db', 'dw', 'dd', 'dq', 'resb', 'resw', 'resd', 'equ', 'times']
        for directive in directives:
            pattern = QRegularExpression(f"\\b{directive}\\b", QRegularExpression.PatternOption.CaseInsensitiveOption)
            self.highlighting_rules.append((pattern, directive_format))
        
        # Labels
        label_format = QTextCharFormat()
        label_format.setForeground(QColor("#22863a"))  # Green
        
        label_pattern = QRegularExpression(r"^\s*[a-zA-Z_][a-zA-Z0-9_]*:")
        self.highlighting_rules.append((label_pattern, label_format))
        
        # Memory addresses
        address_format = QTextCharFormat()
        address_format.setForeground(QColor("#b392f0"))  # Light purple
        
        address_pattern = QRegularExpression(r"\[.*?\]")
        self.highlighting_rules.append((address_pattern, address_format))
    
    def highlightBlock(self, text):
        """Highlight a block of text"""
        for pattern, format in self.highlighting_rules:
            expression = QRegularExpression(pattern)
            match_iterator = expression.globalMatch(text)
            
            while match_iterator.hasNext():
                match = match_iterator.next()
                start = match.capturedStart()
                length = match.capturedLength()
                self.setFormat(start, length, format)
        
        # Handle multi-line comments if needed
        self.highlight_multiline_comments(text)
    
    def highlight_multiline_comments(self, text):
        """Handle multi-line comments (if supported)"""
        # For now, we handle single-line comments with ;
        # Multi-line comments could be added here if needed
        pass
