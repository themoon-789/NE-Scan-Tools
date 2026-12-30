#!/usr/bin/env python3
"""
NE_Scan Desktop — Native Report Viewer Widget
=============================================
เปิดดูผลลัพธ์ `.json`, `.csv`, `.mmd`, `.html`, `.txt` ใน OUTPUT_DIR แบบ Native
แสดงการ์ดสรุป, ตารางกรอง, สีตามระดับความรุนแรง และ Raw Content (ไม่เปิด Browser)
"""

from __future__ import annotations

import csv
import json
import os
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from ne_desktop.theme import mono_font
from ne_desktop.widgets import ResultsTableWidget
from ne_desktop.workers import (
    clear_output_files,
    delete_output_file,
    generate_html_report_task,
    list_output_files,
)


def parse_report_file(path: str) -> tuple[dict[str, int], list[dict[str, Any]], str]:
    """อ่านไฟล์รายงาน JSON/CSV/PDF/Text และสรุปสถิติ + ตารางแถวข้อมูล"""
    ext = os.path.splitext(path)[1].lower()
    if ext == ".pdf":
        with open(path, "rb") as fh:
            data_bytes = fh.read()
        header = data_bytes[:16].decode("ascii", errors="ignore").strip()
        page_count = data_bytes.count(b"/Type /Page") - data_bytes.count(b"/Type /Pages")
        size_kb = len(data_bytes) / 1024.0
        rows = [
            {"field": "File Name", "value": os.path.basename(path)},
            {"field": "Format", "value": header or "PDF"},
            {"field": "Pages", "value": str(max(1, page_count))},
            {"field": "File Size", "value": f"{size_kb:.1f} KB"},
            {"field": "Location", "value": path},
        ]
        summary = (
            f"PDF Document Summary\n"
            f"────────────────────\n"
            f"File   : {os.path.basename(path)}\n"
            f"Header : {header or 'PDF'}\n"
            f"Pages  : {max(1, page_count)}\n"
            f"Size   : {size_kb:.1f} KB\n"
            f"Path   : {path}\n"
        )
        return {"total": len(rows), "critical": 0, "high": 0, "medium": 0, "ok": 1}, rows, summary

    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        raw = fh.read()

    rows: list[dict[str, Any]] = []
    if ext == ".json":
        try:
            data = json.loads(raw)
        except ValueError:
            data = {}
        if isinstance(data, list):
            rows = [r for r in data if isinstance(r, dict)]
        elif isinstance(data, dict):
            for key in ("findings", "results", "nodes", "devices", "rows"):
                val = data.get(key)
                if isinstance(val, list):
                    rows = [r for r in val if isinstance(r, dict)]
                    break
            if not rows:
                rows = [{"key": k, "value": str(v)} for k, v in data.items()]
    elif ext == ".csv":
        reader = csv.DictReader(raw.splitlines())
        rows = [dict(r) for r in reader]

    stats = {"total": len(rows), "critical": 0, "high": 0, "medium": 0, "ok": 0}
    for r in rows:
        sev = str(r.get("severity") or r.get("status") or "").upper()
        if sev in ("CRITICAL", "FAIL"):
            stats["critical"] += 1
        elif sev in ("HIGH", "WARNING"):
            stats["high"] += 1
        elif sev in ("MEDIUM", "UNKNOWN"):
            stats["medium"] += 1
        elif sev in ("OK", "PASS", "ONLINE", "OPEN"):
            stats["ok"] += 1
    return stats, rows, raw


class NativeReportViewerWidget(QWidget):
    """ตัวดูรายงาน Native แท้ พร้อมการ์ดสรุป ตารางกรอง และปุ่มจัดการไฟล์"""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._selected_name = ""

        lay = QVBoxLayout(self)
        lay.setSpacing(10)

        title = QLabel("📄 Native Report Viewer & Output Files")
        title.setObjectName("PageTitle")
        lay.addWidget(title)

        bar = QHBoxLayout()
        self.refresh_btn = QPushButton("🔄 รีเฟรช")
        self.export_html_btn = QPushButton("🌐 Export HTML")
        self.delete_btn = QPushButton("🗑️ ลบไฟล์")
        self.clear_btn = QPushButton("🧹 Clear Output")
        self.clear_btn.setObjectName("DangerBtn")
        for btn in (self.refresh_btn, self.export_html_btn, self.delete_btn, self.clear_btn):
            bar.addWidget(btn)
        bar.addStretch()
        self.status_lbl = QLabel("เลือกไฟล์ทางซ้ายเพื่อเปิดดูรายละเอียด")
        self.status_lbl.setObjectName("StatusBanner")
        bar.addWidget(self.status_lbl)
        lay.addLayout(bar)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        self.file_list = QListWidget()
        self.file_list.setMinimumWidth(250)
        splitter.addWidget(self.file_list)

        right = QWidget()
        r_lay = QVBoxLayout(right)
        r_lay.setContentsMargins(0, 0, 0, 0)

        stat_row = QHBoxLayout()
        self._stat_labels: dict[str, QLabel] = {}
        for key, label in (("total", "TOTAL"), ("critical", "CRITICAL"), ("high", "HIGH / WARN"), ("medium", "MEDIUM"), ("ok", "OK / ONLINE")):
            card = QFrame()
            card.setObjectName("SubCard")
            cl = QVBoxLayout(card)
            t = QLabel(label)
            t.setObjectName("StatLabel")
            v = QLabel("0")
            v.setObjectName("StatValue")
            cl.addWidget(t)
            cl.addWidget(v)
            self._stat_labels[key] = v
            stat_row.addWidget(card)
        r_lay.addLayout(stat_row)

        self.tabs = QTabWidget()
        self.table_widget = ResultsTableWidget("ตารางข้อมูลรายงาน")
        self.raw_view = QPlainTextEdit()
        self.raw_view.setReadOnly(True)
        self.raw_view.setFont(mono_font(11))
        self.tabs.addTab(self.table_widget, "Structured Table")
        self.tabs.addTab(self.raw_view, "Raw Content")
        r_lay.addWidget(self.tabs, 1)

        splitter.addWidget(right)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 3)
        lay.addWidget(splitter, 1)

        self.refresh_btn.clicked.connect(self.refresh_files)
        self.file_list.currentItemChanged.connect(self._on_file_selected)
        self.export_html_btn.clicked.connect(self.export_selected_html)
        self.delete_btn.clicked.connect(self.delete_selected_file)
        self.clear_btn.clicked.connect(self.clear_all_files)

    def apply_theme(self, theme_name: str | None = None) -> None:
        """อัปเดตสีความรุนแรงในตารางรายงานเมื่อสลับธีม"""
        self.table_widget.refresh_theme(theme_name)

    def refresh_files(self) -> int:
        """โหลดรายการไฟล์ทั้งหมดใน OUTPUT_DIR"""
        self.file_list.clear()
        files = list_output_files()
        for f in files:
            item = QListWidgetItem(f"{f['name']}  ({f['size']/1024:.1f} KB)")
            item.setData(Qt.ItemDataRole.UserRole, f)
            self.file_list.addItem(item)
        self.status_lbl.setText(f"พบไฟล์ผลลัพธ์ {len(files)} ไฟล์")
        return len(files)

    def _on_file_selected(self, current: QListWidgetItem | None, _previous: QListWidgetItem | None = None) -> None:
        if current is None:
            self._selected_name = ""
            return
        meta = current.data(Qt.ItemDataRole.UserRole) or {}
        path = meta.get("path", "")
        self._selected_name = meta.get("name", "")
        if not path or not os.path.isfile(path):
            return
        stats, rows, raw = parse_report_file(path)
        for key, lbl in self._stat_labels.items():
            lbl.setText(str(stats.get(key, 0)))
        self.table_widget.set_rows(rows)
        self.raw_view.setPlainText(raw[:120000])
        self.status_lbl.setText(f"กำลังแสดง: {self._selected_name}")

    def export_selected_html(self) -> dict[str, Any] | None:
        """ส่งออกไฟล์ JSON ที่เลือกเป็นรายงาน HTML Dashboard"""
        if not self._selected_name:
            self.status_lbl.setText("⚠️ กรุณาเลือกไฟล์ JSON ก่อน")
            return None
        try:
            res = generate_html_report_task(self._selected_name)
            self.status_lbl.setText(f"✅ ส่งออกแล้ว: {res['file']}")
            self.refresh_files()
            return res
        except ValueError as exc:
            self.status_lbl.setText(f"❌ {exc}")
            return None

    def delete_selected_file(self) -> bool:
        """ลบไฟล์ที่เลือกใน OUTPUT_DIR"""
        if not self._selected_name:
            return False
        res = delete_output_file(self._selected_name)
        if res.get("ok"):
            self.status_lbl.setText(f"✅ ลบแล้ว: {self._selected_name}")
            self._selected_name = ""
            self.refresh_files()
            return True
        self.status_lbl.setText(f"❌ {res.get('error', 'Delete failed')}")
        return False

    def clear_all_files(self, confirm: bool = False) -> int:
        """ล้างไฟล์ผลลัพธ์ทั้งหมดใน OUTPUT_DIR"""
        if not confirm:
            ans = QMessageBox.question(self, "Clear Output", "ต้องการลบไฟล์ผลลัพธ์ทั้งหมดใน output/ ใช่หรือไม่?")
            if ans != QMessageBox.StandardButton.Yes:
                return 0
        res = clear_output_files()
        cnt = int(res.get("deleted_count", 0))
        self.status_lbl.setText(f"✅ ล้างไฟล์ทั้งหมดแล้ว ({cnt} ไฟล์)")
        self._selected_name = ""
        self.table_widget.set_rows([])
        self.raw_view.clear()
        self.refresh_files()
        return cnt
