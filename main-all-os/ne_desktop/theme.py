#!/usr/bin/env python3
"""
NE_Scan Desktop — Theme, QSettings & Infinity (∞) Brand Icon
============================================================
รองรับธีม System / Dark / Light อัตโนมัติ พร้อมไอคอน Infinity วาดด้วย QPainter
"""

from __future__ import annotations

import math

from PySide6.QtCore import QPointF, QRectF, QSettings, Qt
from PySide6.QtGui import (
    QColor,
    QIcon,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPalette,
    QPen,
    QPixmap,
    QRadialGradient,
)
from PySide6.QtWidgets import QApplication

VALID_THEMES = ("system", "dark", "light")
SETTINGS_ORG = "themoon-789"
SETTINGS_APP = "NE_Scan"


def resolve_theme_mode(mode: str, app: QApplication | None = None) -> str:
    """แปลงโหมดธีม (system/dark/light) เป็น dark หรือ light ที่ใช้งานจริง"""
    clean = str(mode or "system").strip().lower()
    if clean in ("dark", "light"):
        return clean
    inst = app if app is not None else QApplication.instance()
    if inst is not None:
        hints = inst.styleHints()
        scheme = hints.colorScheme()
        if scheme == Qt.ColorScheme.Light:
            return "light"
    return "dark"


def build_palette(theme_name: str) -> QPalette:
    """สร้าง QPalette ให้เข้ากับธีม dark หรือ light"""
    pal = QPalette()
    if theme_name == "light":
        pal.setColor(QPalette.ColorRole.Window, QColor("#f8fafc"))
        pal.setColor(QPalette.ColorRole.WindowText, QColor("#0f172a"))
        pal.setColor(QPalette.ColorRole.Base, QColor("#ffffff"))
        pal.setColor(QPalette.ColorRole.AlternateBase, QColor("#f1f5f9"))
        pal.setColor(QPalette.ColorRole.ToolTipBase, QColor("#ffffff"))
        pal.setColor(QPalette.ColorRole.ToolTipText, QColor("#0f172a"))
        pal.setColor(QPalette.ColorRole.Text, QColor("#0f172a"))
        pal.setColor(QPalette.ColorRole.Button, QColor("#e2e8f0"))
        pal.setColor(QPalette.ColorRole.ButtonText, QColor("#0f172a"))
        pal.setColor(QPalette.ColorRole.Highlight, QColor("#0284c7"))
        pal.setColor(QPalette.ColorRole.HighlightedText, QColor("#ffffff"))
    else:
        pal.setColor(QPalette.ColorRole.Window, QColor("#0b1220"))
        pal.setColor(QPalette.ColorRole.WindowText, QColor("#e6edf7"))
        pal.setColor(QPalette.ColorRole.Base, QColor("#111b2e"))
        pal.setColor(QPalette.ColorRole.AlternateBase, QColor("#17233b"))
        pal.setColor(QPalette.ColorRole.ToolTipBase, QColor("#111b2e"))
        pal.setColor(QPalette.ColorRole.ToolTipText, QColor("#e6edf7"))
        pal.setColor(QPalette.ColorRole.Text, QColor("#e6edf7"))
        pal.setColor(QPalette.ColorRole.Button, QColor("#17233b"))
        pal.setColor(QPalette.ColorRole.ButtonText, QColor("#e6edf7"))
        pal.setColor(QPalette.ColorRole.Highlight, QColor("#38bdf8"))
        pal.setColor(QPalette.ColorRole.HighlightedText, QColor("#06121f"))
    return pal


def build_stylesheet(theme_name: str) -> str:
    """สร้าง Qt QSS ตามโทนสี Cyan/Emerald ของ NE_Scan"""
    if theme_name == "light":
        c = {
            "bg": "#f8fafc",
            "panel": "#ffffff",
            "panel2": "#f1f5f9",
            "border": "#cbd5e1",
            "text": "#0f172a",
            "muted": "#64748b",
            "accent": "#0284c7",
            "accent_text": "#ffffff",
            "green": "#059669",
            "danger_bg": "#fee2e2",
            "danger_fg": "#b91c1c",
            "danger_bd": "#fca5a5",
            "beta_bg": "#fef3c7",
            "beta_fg": "#b45309",
            "beta_bd": "#f59e0b",
            "nav_sel": "rgba(2, 132, 199, 0.14)",
        }
    else:
        c = {
            "bg": "#0b1220",
            "panel": "#111b2e",
            "panel2": "#17233b",
            "border": "#243554",
            "text": "#e6edf7",
            "muted": "#8ea3c2",
            "accent": "#38bdf8",
            "accent_text": "#06121f",
            "green": "#34d399",
            "danger_bg": "rgba(248, 113, 113, 0.16)",
            "danger_fg": "#f87171",
            "danger_bd": "rgba(248, 113, 113, 0.45)",
            "beta_bg": "rgba(251, 191, 36, 0.2)",
            "beta_fg": "#fbbf24",
            "beta_bd": "rgba(251, 191, 36, 0.5)",
            "nav_sel": "rgba(56, 189, 248, 0.16)",
        }

    return f"""
    QMainWindow, QWidget {{
        background-color: {c["bg"]};
        color: {c["text"]};
        font-size: 13px;
    }}
    QFrame#Sidebar {{
        background-color: {c["panel"]};
        border-right: 1px solid {c["border"]};
    }}
    QFrame#Card {{
        background-color: {c["panel"]};
        border: 1px solid {c["border"]};
        border-radius: 10px;
    }}
    QFrame#SubCard {{
        background-color: {c["panel2"]};
        border: 1px solid {c["border"]};
        border-radius: 8px;
    }}
    QLabel#BrandTitle {{
        color: {c["accent"]};
        font-size: 18px;
        font-weight: 700;
    }}
    QLabel#BetaBadge {{
        background-color: {c["beta_bg"]};
        color: {c["beta_fg"]};
        border: 1px solid {c["beta_bd"]};
        border-radius: 5px;
        padding: 1px 6px;
        font-size: 10px;
        font-weight: 700;
    }}
    QLabel#PageTitle {{
        font-size: 19px;
        font-weight: 700;
    }}
    QLabel#MutedText {{
        color: {c["muted"]};
        font-size: 12px;
    }}
    QLabel#StatLabel {{
        color: {c["muted"]};
        font-size: 11px;
        font-weight: 600;
    }}
    QLabel#StatValue {{
        color: {c["text"]};
        font-size: 20px;
        font-weight: 700;
    }}
    QLabel#StatSub {{
        color: {c["accent"]};
        font-size: 11px;
    }}
    QLabel#StatusBanner {{
        color: {c["accent"]};
        font-size: 12px;
        padding: 2px 0;
    }}
    QListWidget#NavList {{
        background-color: transparent;
        border: none;
        outline: none;
    }}
    QListWidget#NavList::item {{
        padding: 8px 10px;
        border-radius: 8px;
        margin: 1px 0;
        color: {c["text"]};
    }}
    QListWidget#NavList::item:hover {{
        background-color: {c["panel2"]};
    }}
    QListWidget#NavList::item:selected {{
        background-color: {c["nav_sel"]};
        color: {c["accent"]};
        font-weight: 600;
    }}
    QPushButton {{
        background-color: {c["panel2"]};
        color: {c["text"]};
        border: 1px solid {c["border"]};
        border-radius: 7px;
        padding: 6px 13px;
        font-weight: 600;
    }}
    QPushButton:hover {{
        border-color: {c["accent"]};
    }}
    QPushButton#PrimaryBtn {{
        background-color: {c["accent"]};
        color: {c["accent_text"]};
        border: none;
    }}
    QPushButton#DangerBtn {{
        background-color: {c["danger_bg"]};
        color: {c["danger_fg"]};
        border: 1px solid {c["danger_bd"]};
    }}
    QPushButton#AccentBtn {{
        background-color: {c["green"]};
        color: #052e16;
        border: none;
    }}
    QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox, QPlainTextEdit, QTextEdit {{
        background-color: {c["panel2"]};
        color: {c["text"]};
        border: 1px solid {c["border"]};
        border-radius: 7px;
        padding: 5px 9px;
    }}
    QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QDoubleSpinBox:focus, QPlainTextEdit:focus {{
        border-color: {c["accent"]};
    }}
    QTableWidget, QListWidget {{
        background-color: {c["panel"]};
        border: 1px solid {c["border"]};
        border-radius: 8px;
        gridline-color: {c["border"]};
    }}
    QHeaderView::section {{
        background-color: {c["panel2"]};
        color: {c["muted"]};
        border: none;
        border-bottom: 1px solid {c["border"]};
        padding: 6px 8px;
        font-weight: 600;
        font-size: 11px;
    }}
    QTabWidget::pane {{
        border: 1px solid {c["border"]};
        border-radius: 8px;
        background-color: {c["panel"]};
    }}
    QTabBar::tab {{
        background-color: {c["panel2"]};
        color: {c["muted"]};
        padding: 6px 14px;
        border-top-left-radius: 6px;
        border-top-right-radius: 6px;
        margin-right: 3px;
    }}
    QTabBar::tab:selected {{
        background-color: {c["panel"]};
        color: {c["accent"]};
        font-weight: 600;
    }}
    """


def apply_theme(app: QApplication, mode: str = "system") -> str:
    """ปรับใช้ธีมกับ QApplication และคืนชื่อธีมที่ใช้จริง (dark/light)"""
    resolved = resolve_theme_mode(mode, app=app)
    app.setStyle("Fusion")
    app.setPalette(build_palette(resolved))
    app.setStyleSheet(build_stylesheet(resolved))
    return resolved


def create_infinity_pixmap(size: int = 128) -> QPixmap:
    """วาดโลโก้ Infinity (∞) เรืองแสง Cyan→Emerald→Indigo บนพื้นหลัง Dark Navy"""
    px = max(24, int(size))
    pm = QPixmap(px, px)
    pm.fill(Qt.GlobalColor.transparent)

    painter = QPainter(pm)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

    margin = px * 0.05
    rect = QRectF(margin, margin, px - 2 * margin, px - 2 * margin)
    corner = px * 0.22

    bg_grad = QLinearGradient(0, 0, 0, px)
    bg_grad.setColorAt(0.0, QColor("#060b16"))
    bg_grad.setColorAt(1.0, QColor("#122140"))
    painter.setBrush(bg_grad)
    painter.setPen(QPen(QColor("#2b6cb0"), max(1.2, px * 0.018)))
    painter.drawRoundedRect(rect, corner, corner)

    glow = QRadialGradient(QPointF(px / 2, px / 2), px * 0.44)
    glow.setColorAt(0.0, QColor(56, 189, 248, 85))
    glow.setColorAt(0.55, QColor(52, 211, 153, 30))
    glow.setColorAt(1.0, QColor(6, 11, 22, 0))
    painter.setBrush(glow)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.drawRoundedRect(rect, corner, corner)

    cx = cy = px / 2.0
    rx = px * 0.34
    ry = px * 0.24
    path = QPainterPath()
    steps = 120
    for i in range(steps + 1):
        t = (2.0 * math.pi * i) / steps
        x = cx + rx * math.sin(t)
        y = cy + ry * math.sin(t) * math.cos(t)
        if i == 0:
            path.moveTo(x, y)
        else:
            path.lineTo(x, y)

    inf_grad = QLinearGradient(cx - rx, cy, cx + rx, cy)
    inf_grad.setColorAt(0.0, QColor("#38bdf8"))
    inf_grad.setColorAt(0.5, QColor("#34d399"))
    inf_grad.setColorAt(1.0, QColor("#818cf8"))

    glow_pen = QPen(inf_grad, max(3.5, px * 0.145), Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
    painter.setOpacity(0.28)
    painter.setPen(glow_pen)
    painter.setBrush(Qt.BrushStyle.NoBrush)
    painter.drawPath(path)

    painter.setOpacity(1.0)
    main_pen = QPen(inf_grad, max(2.2, px * 0.088), Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
    painter.setPen(main_pen)
    painter.drawPath(path)

    # Focal dots inside both loops of the infinity emblem
    dot_r = max(1.6, px * 0.036)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor("#38bdf8"))
    painter.drawEllipse(QPointF(cx - rx * 0.62, cy), dot_r, dot_r)
    painter.setBrush(QColor("#34d399"))
    painter.drawEllipse(QPointF(cx + rx * 0.62, cy), dot_r, dot_r)

    painter.end()
    return pm


def create_infinity_icon(size: int = 128) -> QIcon:
    """สร้าง QIcon รูป Infinity สำหรับ Window, Dock และ System Tray"""
    icon = QIcon()
    for sz in (32, 64, size):
        icon.addPixmap(create_infinity_pixmap(sz))
    return icon


def load_ui_settings() -> dict[str, object]:
    """โหลดค่าการตั้งค่า UI ล่าสุดจาก QSettings"""
    qs = QSettings(SETTINGS_ORG, SETTINGS_APP)
    theme = str(qs.value("ui/theme", "system") or "system").strip().lower()
    if theme not in VALID_THEMES:
        theme = "system"
    return {
        "theme": theme,
        "geometry": qs.value("window/geometry"),
    }


def save_ui_settings(theme: str | None = None, geometry: object = None) -> None:
    """บันทึกค่าธีมและขนาด/ตำแหน่งหน้าต่างลง QSettings"""
    qs = QSettings(SETTINGS_ORG, SETTINGS_APP)
    if theme is not None and theme in VALID_THEMES:
        qs.setValue("ui/theme", theme)
    if geometry is not None:
        qs.setValue("window/geometry", geometry)
    qs.sync()
