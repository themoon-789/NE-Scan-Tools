#!/usr/bin/env python3
"""
NE_Scan Desktop — Reusable Native Qt Widgets
=============================================
กราฟเส้น (`QPainter`), Radial Gauges (`QPainter`), ตารางผลลัพธ์พร้อม Filter/CSV Export,
และ Embedded Console Panel สำหรับควบคุม subprocess ระยะยาว (Theme-Aware 2027)
"""

from __future__ import annotations

import os
from typing import Any

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QPainter, QPainterPath, QPen, QValidator
from PySide6.QtWidgets import (
    QAbstractSpinBox,
    QDoubleSpinBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

import ne_paths
from ne_desktop.theme import (
    get_chart_palette,
    get_current_theme,
    get_severity_colors,
    get_theme_tokens,
    mono_font,
    ui_font,
)
from ne_desktop.workers import ManagedProcessController
from ne_toolkit.models import rows_to_csv

CHART_PALETTE = get_chart_palette("dark")
SEVERITY_COLORS: dict[str, str] = get_severity_colors("dark")


class LineChartWidget(QWidget):
    """กราฟเส้น Native วาดด้วย QPainter พร้อมเส้น Threshold และ Legend (Theme-Aware)"""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._series: list[dict[str, Any]] = []
        self._warn: float | None = None
        self._crit: float | None = None
        self.setMinimumHeight(195)

    def set_data(
        self,
        series_list: list[dict[str, Any]] | None,
        warning_threshold: float | None = None,
        critical_threshold: float | None = None,
    ) -> None:
        """อัปเดตชุดข้อมูลกราฟและสั่งวาดใหม่"""
        self._series = [s for s in (series_list or []) if isinstance(s, dict) and s.get("points")]
        self._warn = float(warning_threshold) if warning_threshold is not None else None
        self._crit = float(critical_threshold) if critical_threshold is not None else None
        self.update()

    def paintEvent(self, event: Any) -> None:  # noqa: N802
        super().paintEvent(event)
        mode = get_current_theme()
        tokens = get_theme_tokens(mode)
        palette = get_chart_palette(mode)

        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        w, h = float(self.width()), float(self.height())
        painter.setBrush(QColor(tokens["chart_bg"]))
        painter.setPen(QPen(QColor(tokens["chart_border"]), 1.0))
        painter.drawRoundedRect(QRectF(1, 1, w - 2, h - 2), 10, 10)

        if not self._series:
            painter.setPen(QColor(tokens["muted"]))
            painter.setFont(ui_font(11))
            painter.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "ไม่มีข้อมูลกราฟ")
            painter.end()
            return

        pad_l, pad_r, pad_t, pad_b = 54.0, 20.0, 32.0, 30.0
        plot_w = max(20.0, w - pad_l - pad_r)
        plot_h = max(20.0, h - pad_t - pad_b)

        vals: list[float] = []
        for s in self._series:
            for pt in s.get("points", []):
                raw_val = pt.get("value") if pt.get("value") is not None else pt.get("y", 0.0)
                vals.append(float(raw_val or 0.0))
        if self._warn is not None:
            vals.append(self._warn)
        if self._crit is not None:
            vals.append(self._crit)

        min_y = min(0.0, min(vals))
        max_y = max(vals)
        if max_y <= min_y:
            max_y = min_y + 10.0
        span_y = max_y - min_y

        def to_y(val: float) -> float:
            return pad_t + plot_h - ((val - min_y) / span_y) * plot_h

        def to_x(idx: int, total: int) -> float:
            if total <= 1:
                return pad_l + plot_w / 2.0
            return pad_l + (idx / (total - 1)) * plot_w

        grid_pen = QPen(QColor(tokens["chart_grid"]), 1.0)
        painter.setFont(mono_font(9))
        for i in range(5):
            gy = pad_t + (i / 4.0) * plot_h
            gval = max_y - (i / 4.0) * span_y
            painter.setPen(grid_pen)
            painter.drawLine(QPointF(pad_l, gy), QPointF(w - pad_r, gy))
            painter.setPen(QColor(tokens["muted"]))
            painter.drawText(
                QRectF(4, gy - 8, pad_l - 10, 16),
                Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                f"{gval:.1f}",
            )

        if self._warn is not None:
            wy = to_y(self._warn)
            painter.setPen(QPen(QColor(tokens["amber"]), 1.4, Qt.PenStyle.DashLine))
            painter.drawLine(QPointF(pad_l, wy), QPointF(w - pad_r, wy))
        if self._crit is not None:
            cy = to_y(self._crit)
            painter.setPen(QPen(QColor(tokens["danger"]), 1.4, Qt.PenStyle.DashLine))
            painter.drawLine(QPointF(pad_l, cy), QPointF(w - pad_r, cy))

        painter.setFont(ui_font(10, QFont.Weight.DemiBold))
        for s_idx, s in enumerate(self._series):
            color = QColor(palette[s_idx % len(palette)])
            pts = s.get("points", [])
            path = QPainterPath()
            for idx, pt in enumerate(pts):
                px = to_x(idx, len(pts))
                raw_val = pt.get("value") if pt.get("value") is not None else pt.get("y", 0.0)
                py = to_y(float(raw_val or 0.0))
                if idx == 0:
                    path.moveTo(px, py)
                else:
                    path.lineTo(px, py)
            painter.setPen(QPen(color, 2.2, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawPath(path)

            painter.setBrush(color)
            painter.setPen(Qt.PenStyle.NoPen)
            for idx, pt in enumerate(pts):
                px = to_x(idx, len(pts))
                raw_val = pt.get("value") if pt.get("value") is not None else pt.get("y", 0.0)
                py = to_y(float(raw_val or 0.0))
                painter.drawEllipse(QPointF(px, py), 3.2, 3.2)

            lx = pad_l + s_idx * 150.0
            painter.drawRoundedRect(QRectF(lx, 10, 10, 10), 3, 3)
            painter.setPen(QColor(tokens["text"]))
            label = str(s.get("name") or s.get("label") or f"Series {s_idx + 1}")
            unit = str(s.get("unit", ""))
            painter.drawText(QPointF(lx + 15, 19), f"{label} ({unit})" if unit else label)

        first_pts = self._series[0].get("points", [])
        if first_pts:
            painter.setFont(mono_font(9))
            painter.setPen(QColor(tokens["muted"]))
            t_start = str(first_pts[0].get("ts") or first_pts[0].get("x") or "")
            t_end = str(first_pts[-1].get("ts") or first_pts[-1].get("x") or "")
            painter.drawText(QRectF(pad_l, h - 22, 160, 18), Qt.AlignmentFlag.AlignLeft, t_start)
            painter.drawText(QRectF(w - pad_r - 160, h - 22, 160, 18), Qt.AlignmentFlag.AlignRight, t_end)

        painter.end()


class RadialGaugeWidget(QWidget):
    """เกจวงกลมครึ่งวง Native วาดด้วย QPainter สำหรับ CPU/RAM/Metrics (Theme-Aware)"""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._items: list[dict[str, Any]] = []
        self.setMinimumHeight(118)

    def set_gauges(self, items: list[dict[str, Any]] | None) -> None:
        """อัปเดตรายการเกจและสั่งวาดใหม่"""
        self._items = [it for it in (items or []) if isinstance(it, dict)]
        self.setVisible(bool(self._items))
        self.update()

    def paintEvent(self, event: Any) -> None:  # noqa: N802
        super().paintEvent(event)
        if not self._items:
            return
        tokens = get_theme_tokens(get_current_theme())
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        count = len(self._items)
        card_w = min(200.0, max(128.0, (self.width() - 12.0) / max(1, count)))
        for idx, item in enumerate(self._items):
            ox = idx * (card_w + 10.0)
            card = QRectF(ox + 2, 4, card_w - 6, self.height() - 8)
            painter.setBrush(QColor(tokens["surface"]))
            painter.setPen(QPen(QColor(tokens["border"]), 1.0))
            painter.drawRoundedRect(card, 10, 10)

            val = float(item.get("value", 0.0) or 0.0)
            max_val = float(item.get("max", 100.0) or 100.0)
            pct = max(0.0, min(100.0, (val / max_val) * 100.0)) if max_val > 0 else 0.0
            col = QColor(
                tokens["danger"] if pct >= 90 else (tokens["amber"] if pct >= 75 else tokens["emerald"])
            )

            arc_rect = QRectF(card.center().x() - 42, card.top() + 14, 84, 84)
            painter.setPen(QPen(QColor(tokens["chart_grid"]), 9.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
            painter.drawArc(arc_rect, 0, 180 * 16)
            painter.setPen(QPen(col, 9.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
            painter.drawArc(arc_rect, 180 * 16, -int((pct / 100.0) * 180 * 16))

            unit = str(item.get("unit", "%"))
            painter.setPen(QColor(tokens["text"]))
            painter.setFont(mono_font(12, QFont.Weight.Bold))
            painter.drawText(
                QRectF(card.left(), card.top() + 36, card.width(), 24),
                Qt.AlignmentFlag.AlignCenter,
                f"{val:.1f}{unit}",
            )
            painter.setPen(QColor(tokens["muted"]))
            painter.setFont(ui_font(10, QFont.Weight.DemiBold))
            painter.drawText(
                QRectF(card.left() + 6, card.bottom() - 28, card.width() - 12, 22),
                Qt.AlignmentFlag.AlignCenter,
                str(item.get("label", "Metric")),
            )
        painter.end()


class ResultsTableWidget(QWidget):
    """ตารางผลลัพธ์ Native พร้อมกล่อง Filter, Sort และปุ่ม Export CSV (กัน Formula Injection)"""

    def __init__(self, title: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._rows: list[dict[str, Any]] = []
        self._columns: list[str] = []
        self._csv_override: str | None = None

        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(6)

        bar = QHBoxLayout()
        self.title_label = QLabel(title)
        self.title_label.setObjectName("MutedText")
        bar.addWidget(self.title_label)
        bar.addStretch()

        self.filter_input = QLineEdit()
        self.filter_input.setPlaceholderText("🔍 กรองข้อมูลในตาราง...")
        self.filter_input.setMaximumWidth(260)
        self.filter_input.textChanged.connect(self._apply_filter)
        bar.addWidget(self.filter_input)

        self.export_btn = QPushButton("⬇️ Export CSV")
        self.export_btn.setObjectName("PillBtn")
        self.export_btn.clicked.connect(self.export_csv_dialog)
        bar.addWidget(self.export_btn)
        lay.addLayout(bar)

        self.table = QTableWidget(0, 0)
        self.table.setSortingEnabled(True)
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setDefaultSectionSize(30)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.table.horizontalHeader().setStretchLastSection(True)
        lay.addWidget(self.table)

    def set_rows(
        self,
        rows: list[dict[str, Any]] | None,
        columns: list[str] | None = None,
        export_csv: str | None = None,
    ) -> None:
        """อัปเดตข้อมูลแถวและคอลัมน์ในตาราง"""
        self._rows = list(rows or [])
        self._csv_override = export_csv
        if columns:
            self._columns = list(columns)
        elif self._rows and isinstance(self._rows[0], dict):
            self._columns = [k for k in self._rows[0].keys() if k not in ("raw_text", "content")][:12]
        else:
            self._columns = []

        sev_colors = get_severity_colors(get_current_theme())
        self.table.setSortingEnabled(False)
        self.table.setColumnCount(len(self._columns))
        self.table.setHorizontalHeaderLabels(self._columns)
        self.table.setRowCount(len(self._rows))
        for r_idx, row in enumerate(self._rows):
            for c_idx, col in enumerate(self._columns):
                val = row.get(col, "") if isinstance(row, dict) else ""
                text = str(val) if val is not None else ""
                item = QTableWidgetItem(text)
                upper = text.upper()
                if col.lower() in ("severity", "status") and upper in sev_colors:
                    item.setForeground(QColor(sev_colors[upper]))
                self.table.setItem(r_idx, c_idx, item)
        self.table.setSortingEnabled(True)
        self.table.resizeColumnsToContents()
        self._apply_filter(self.filter_input.text())

    def refresh_theme(self, theme_name: str | None = None) -> None:
        """อัปเดตสีข้อความตามระดับความรุนแรงในตารางเมื่อสลับธีม Light/Dark"""
        sev_colors = get_severity_colors(theme_name)
        for c_idx, col in enumerate(self._columns):
            if col.lower() not in ("severity", "status"):
                continue
            for r_idx in range(self.table.rowCount()):
                item = self.table.item(r_idx, c_idx)
                if item is None:
                    continue
                upper = item.text().upper()
                if upper in sev_colors:
                    item.setForeground(QColor(sev_colors[upper]))

    def _apply_filter(self, needle: str) -> None:
        q = str(needle or "").strip().lower()
        for r_idx in range(self.table.rowCount()):
            if not q:
                self.table.setRowHidden(r_idx, False)
                continue
            matched = False
            for c_idx in range(self.table.columnCount()):
                item = self.table.item(r_idx, c_idx)
                if item and q in item.text().lower():
                    matched = True
                    break
            self.table.setRowHidden(r_idx, not matched)

    def build_csv_text(self) -> str:
        """สร้างข้อความ CSV ที่ป้องกัน Formula Injection"""
        if self._csv_override:
            return self._csv_override
        if not self._columns:
            return ""
        return rows_to_csv(self._rows, self._columns)

    def export_csv_dialog(self, out_path: str | None = None) -> str:
        """บันทึกตารางออกเป็นไฟล์ CSV ลง OUTPUT_DIR โดยปลอดภัยแม้ CWD อ่านได้อย่างเดียว"""
        target = out_path
        if not target:
            os.makedirs(ne_paths.OUTPUT_DIR, exist_ok=True)
            default_path = os.path.join(ne_paths.OUTPUT_DIR, "ne_scan_export.csv")
            target, _ = QFileDialog.getSaveFileName(self, "Export CSV", default_path, "CSV Files (*.csv)")
        if not target:
            return ""
        target = ne_paths.out_path(target)
        parent = os.path.dirname(target)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(target, "w", encoding="utf-8") as fh:
            fh.write(self.build_csv_text())
        return target


class ConsolePanelWidget(QWidget):
    """Console ฝังในแอพสำหรับ Start/Stop โปรเซสพื้นหลัง (เช่น SCP/SFTP Server, Continuous Monitor)"""

    def __init__(
        self,
        title: str,
        script_relpath: str,
        args_placeholder: str = "",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.script_relpath = script_relpath
        self.controller = ManagedProcessController(self)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(6)

        top = QHBoxLayout()
        lbl = QLabel(title)
        lbl.setStyleSheet("font-weight: 700;")
        top.addWidget(lbl)
        self.args_input = QLineEdit()
        self.args_input.setPlaceholderText(args_placeholder or "อาร์กิวเมนต์เพิ่มเติม (optional)")
        top.addWidget(self.args_input)
        self.start_btn = QPushButton("▶ Start")
        self.start_btn.setObjectName("PrimaryBtn")
        self.stop_btn = QPushButton("■ Stop")
        self.stop_btn.setObjectName("DangerBtn")
        self.clear_btn = QPushButton("Clear")
        top.addWidget(self.start_btn)
        top.addWidget(self.stop_btn)
        top.addWidget(self.clear_btn)
        lay.addLayout(top)

        self.status_lbl = QLabel("สถานะ: หยุดทำงาน")
        self.status_lbl.setObjectName("MutedText")
        lay.addWidget(self.status_lbl)

        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        self.output.setMaximumBlockCount(1500)
        self.output.setFont(mono_font(11))
        lay.addWidget(self.output)

        self.start_btn.clicked.connect(self.start_service)
        self.stop_btn.clicked.connect(self.stop_service)
        self.clear_btn.clicked.connect(self.output.clear)
        self.controller.line_received.connect(self.output.appendPlainText)
        self.controller.stopped.connect(self._on_stopped)

    def start_service(self) -> bool:
        """เริ่มรันบริการใน embedded console"""
        import shlex

        raw = self.args_input.text().strip()
        extra = shlex.split(raw) if raw else []
        ok = self.controller.start(self.script_relpath, extra_args=extra)
        if ok:
            self.status_lbl.setText("สถานะ: กำลังทำงาน...")
        return ok

    def stop_service(self) -> None:
        """หยุดบริการที่กำลังรันอยู่"""
        self.controller.stop()

    def _on_stopped(self, rc: int) -> None:
        self.status_lbl.setText(f"สถานะ: หยุดทำงาน (exit {rc})")


_THAI_DIGITS = str.maketrans("๐๑๒๓๔๕๖๗๘๙", "0123456789")


def _strip_affixes(text: str, prefix: str, suffix: str) -> str:
    s = text.translate(_THAI_DIGITS)
    if prefix and s.startswith(prefix):
        s = s[len(prefix) :]
    if suffix and s.endswith(suffix):
        s = s[: -len(suffix)]
    return s.strip()


class NumericSpinBox(QSpinBox):
    """QSpinBox ที่พิมพ์ตัวเลขหลายหลักและเลขไทย (๐-๙) ได้อิสระ พร้อม clamp ค่าเมื่อยืนยัน"""

    def __init__(self, lo: int = 0, hi: int = 100, val: int = 0, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setRange(lo, hi)
        self.setValue(val)
        self.setCorrectionMode(QAbstractSpinBox.CorrectionMode.CorrectToNearestValue)
        self.setKeyboardTracking(True)
        self.setAccelerated(True)

    def validate(self, text: str, pos: int) -> tuple[QValidator.State, str, int]:
        norm = text.translate(_THAI_DIGITS)
        s = _strip_affixes(norm, self.prefix(), self.suffix())
        if s == "" or (self.minimum() < 0 and s == "-"):
            return (QValidator.State.Intermediate, norm, pos)
        if not (s.isdigit() or (self.minimum() < 0 and s.startswith("-") and s[1:].isdigit())):
            return (QValidator.State.Invalid, norm, pos)
        max_digits = max(len(str(abs(self.maximum()))), len(str(abs(self.minimum())))) + 2
        if len(s.lstrip("-")) > max_digits:
            return (QValidator.State.Invalid, norm, pos)
        num = int(s)
        if self.minimum() <= num <= self.maximum():
            return (QValidator.State.Acceptable, norm, pos)
        return (QValidator.State.Intermediate, norm, pos)

    def fixup(self, text: str) -> str:
        s = _strip_affixes(text, self.prefix(), self.suffix())
        digits = "".join(ch for ch in s if ch.isdigit() or (ch == "-" and self.minimum() < 0))
        try:
            num = int(digits)
        except ValueError:
            num = self.minimum()
        clamped = max(self.minimum(), min(self.maximum(), num))
        return f"{self.prefix()}{clamped}{self.suffix()}"


class NumericDoubleSpinBox(QDoubleSpinBox):
    """QDoubleSpinBox ที่พิมพ์ทศนิยมหลายหลักและเลขไทย (๐-๙) ได้อิสระ พร้อม clamp ค่าเมื่อยืนยัน"""

    def __init__(
        self,
        lo: float = 0.0,
        hi: float = 100.0,
        val: float = 0.0,
        step: float = 0.1,
        decimals: int = 2,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setRange(lo, hi)
        self.setSingleStep(step)
        self.setDecimals(decimals)
        self.setValue(val)
        self.setCorrectionMode(QAbstractSpinBox.CorrectionMode.CorrectToNearestValue)
        self.setKeyboardTracking(True)
        self.setAccelerated(True)

    def validate(self, text: str, pos: int) -> tuple[QValidator.State, str, int]:
        norm = text.translate(_THAI_DIGITS)
        s = _strip_affixes(norm, self.prefix(), self.suffix())
        if s in ("", ".") or (self.minimum() < 0 and s in ("-", "-.")):
            return (QValidator.State.Intermediate, norm, pos)
        body = s[1:] if (self.minimum() < 0 and s.startswith("-")) else s
        if body.count(".") > 1 or not body.replace(".", "").isdigit():
            return (QValidator.State.Invalid, norm, pos)
        int_part = body.split(".", 1)[0]
        max_digits = max(len(str(int(abs(self.maximum())))), len(str(int(abs(self.minimum()))))) + 2
        if len(int_part) > max_digits:
            return (QValidator.State.Invalid, norm, pos)
        if body.endswith("."):
            return (QValidator.State.Intermediate, norm, pos)
        num = float(s)
        if self.minimum() <= num <= self.maximum():
            return (QValidator.State.Acceptable, norm, pos)
        return (QValidator.State.Intermediate, norm, pos)

    def fixup(self, text: str) -> str:
        s = _strip_affixes(text, self.prefix(), self.suffix())
        cleaned = "".join(ch for ch in s if ch.isdigit() or ch == "." or (ch == "-" and self.minimum() < 0))
        try:
            num = float(cleaned)
        except ValueError:
            num = self.minimum()
        clamped = max(self.minimum(), min(self.maximum(), num))
        return f"{self.prefix()}{clamped:.{self.decimals()}f}{self.suffix()}"
