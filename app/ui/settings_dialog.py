from __future__ import annotations
from PySide6.QtWidgets import QDialog, QVBoxLayout, QHBoxLayout, QLabel, QSpinBox, QPushButton
from PySide6.QtCore import Qt

class SettingsDialog(QDialog):
    def __init__(self, parent=None, max_handles: int = 200000):
        super().__init__(parent)
        self.setWindowTitle("设置")
        self._max_handles = max_handles
        layout = QVBoxLayout(self)

        row = QHBoxLayout()
        row.addWidget(QLabel("深度扫描最大句柄数 (0=不限制):"))
        self.spin_max = QSpinBox()
        self.spin_max.setRange(0, 5_000_000)
        self.spin_max.setSingleStep(10000)
        self.spin_max.setValue(max_handles)
        row.addWidget(self.spin_max, 1)
        layout.addLayout(row)

        btn_row = QHBoxLayout()
        btn_row.addStretch(1)
        self.btn_ok = QPushButton("保存")
        self.btn_cancel = QPushButton("取消")
        btn_row.addWidget(self.btn_ok)
        btn_row.addWidget(self.btn_cancel)
        layout.addLayout(btn_row)

        self.btn_ok.clicked.connect(self.accept)
        self.btn_cancel.clicked.connect(self.reject)

    def max_handles(self) -> int:
        return int(self.spin_max.value())

