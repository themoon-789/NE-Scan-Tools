#!/usr/bin/env python3
"""
NE_Scan Desktop — 2027 Theme System, Design Tokens & Infinity (∞) Brand Icon
============================================================================
รองรับธีม 2027 Obsidian Telemetry (Dark) และ Porcelain Precision (Light)
พร้อม System/Dark/Light อัตโนมัติ, Cross-platform Typography Stack และ QPainter Tokens
"""

from __future__ import annotations

import math

from PySide6.QtCore import QPointF, QRectF, QSettings, Qt
from PySide6.QtGui import (
    QColor,
    QFont,
    QFontDatabase,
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

UI_FONT_FAMILIES = [
    "SF Pro Text",
    "Segoe UI Variable",
    "Inter",
    "Noto Sans",
    "Helvetica Neue",
    "Arial",
]

MONO_FONT_FAMILIES = [
    "JetBrains Mono",
    "SF Mono",
    "Cascadia Mono",
    "Menlo",
    "Consolas",
    "DejaVu Sans Mono",
]

THEME_TOKENS: dict[str, dict[str, str]] = {
    "dark": {
        "name": "Obsidian Telemetry 2027",
        "bg": "#070B14",
        "sidebar": "#0B1120",
        "surface": "#10192D",
        "surface_elevated": "#16223C",
        "surface_hover": "#1C2B4B",
        "surface_alt": "#0D1526",
        "border": "#223252",
        "border_subtle": "#1A2742",
        "border_focus": "#38BDF8",
        "text": "#F1F5F9",
        "text_secondary": "#CBD5E1",
        "muted": "#94A3B8",
        "accent": "#38BDF8",
        "accent_fg": "#38BDF8",
        "accent_hover": "#7DD3FC",
        "accent_pressed": "#0EA5E9",
        "accent_text": "#04111E",
        "primary_btn_bg": "#38BDF8",
        "primary_btn_hover": "#7DD3FC",
        "primary_btn_text": "#04111E",
        "emerald": "#34D399",
        "emerald_hover": "#6EE7B7",
        "emerald_text": "#032215",
        "amber": "#FBBF24",
        "danger": "#F87171",
        "violet": "#A78BFA",
        "teal": "#2DD4BF",
        "danger_bg": "rgba(248, 113, 113, 0.16)",
        "danger_fg": "#FCA5A5",
        "danger_bd": "rgba(248, 113, 113, 0.48)",
        "beta_bg": "rgba(251, 191, 36, 0.18)",
        "beta_fg": "#FCD34D",
        "beta_bd": "rgba(251, 191, 36, 0.52)",
        "banner_bg": "rgba(56, 189, 248, 0.10)",
        "banner_bd": "rgba(56, 189, 248, 0.30)",
        "nav_sel": "rgba(56, 189, 248, 0.16)",
        "nav_hover": "rgba(148, 163, 184, 0.10)",
        "chart_bg": "#0A101F",
        "chart_grid": "#1A2742",
        "chart_border": "#223252",
        "canvas_bg": "#070B14",
        "node_bg": "#131E36",
        "node_border": "#293D63",
        "tooltip_bg": "#16223C",
        "tooltip_fg": "#F1F5F9",
        "scrollbar_bg": "#0A101F",
        "scrollbar_handle": "#273A5E",
        "scrollbar_handle_hover": "#38BDF8",
        "splitter": "#1E2D4A",
    },
    "light": {
        "name": "Porcelain Precision 2027",
        "bg": "#F4F7FB",
        "sidebar": "#FFFFFF",
        "surface": "#FFFFFF",
        "surface_elevated": "#EEF3FA",
        "surface_hover": "#E2EAF5",
        "surface_alt": "#F8FAFC",
        "border": "#D5DFEC",
        "border_subtle": "#E2E8F0",
        "border_focus": "#0284C7",
        "text": "#0F172A",
        "text_secondary": "#334155",
        "muted": "#475569",
        "accent": "#0284C7",
        "accent_fg": "#0369A1",
        "accent_hover": "#0369A1",
        "accent_pressed": "#075985",
        "accent_text": "#FFFFFF",
        "primary_btn_bg": "#0369A1",
        "primary_btn_hover": "#075985",
        "primary_btn_text": "#FFFFFF",
        "emerald": "#047857",
        "emerald_hover": "#065F46",
        "emerald_text": "#FFFFFF",
        "amber": "#B45309",
        "danger": "#B91C1C",
        "violet": "#6D28D9",
        "teal": "#0F766E",
        "danger_bg": "#FEE2E2",
        "danger_fg": "#B91C1C",
        "danger_bd": "#FCA5A5",
        "beta_bg": "#FEF3C7",
        "beta_fg": "#92400E",
        "beta_bd": "#F59E0B",
        "banner_bg": "#E0F2FE",
        "banner_bd": "#BAE6FD",
        "nav_sel": "rgba(2, 132, 199, 0.13)",
        "nav_hover": "rgba(15, 23, 42, 0.05)",
        "chart_bg": "#FFFFFF",
        "chart_grid": "#E2E8F0",
        "chart_border": "#CBD5E1",
        "canvas_bg": "#EEF3FA",
        "node_bg": "#FFFFFF",
        "node_border": "#CBD5E1",
        "tooltip_bg": "#0F172A",
        "tooltip_fg": "#F8FAFC",
        "scrollbar_bg": "#EEF3FA",
        "scrollbar_handle": "#CBD5E1",
        "scrollbar_handle_hover": "#64748B",
        "splitter": "#D5DFEC",
    },
}

_CURRENT_THEME = "dark"


def get_current_theme() -> str:
    """คืนชื่อธีมที่ใช้งานอยู่ปัจจุบัน (dark หรือ light)"""
    return _CURRENT_THEME


def _select_font_families(preferred: list[str]) -> list[str]:
    if QApplication.instance() is not None:
        avail = set(QFontDatabase.families())
        matched = [f for f in preferred if f in avail]
        if matched:
            return matched
    return list(preferred)


def ui_font(size: int = 12, weight: QFont.Weight = QFont.Weight.Normal) -> QFont:
    """สร้าง QFont สำหรับข้อความ UI พร้อม cross-platform fallback stack"""
    font = QFont()
    font.setFamilies(_select_font_families(UI_FONT_FAMILIES))
    font.setPointSize(int(size))
    font.setWeight(weight)
    return font


def mono_font(size: int = 11, weight: QFont.Weight = QFont.Weight.Normal) -> QFont:
    """สร้าง QFont แบบ Monospace พร้อม fallback (JetBrains Mono/SF Mono/Cascadia/Menlo/Consolas)"""
    font = QFont()
    font.setFamilies(_select_font_families(MONO_FONT_FAMILIES))
    font.setStyleHint(QFont.StyleHint.Monospace)
    font.setPointSize(int(size))
    font.setWeight(weight)
    return font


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


def get_theme_tokens(theme_name: str | None = None, app: QApplication | None = None) -> dict[str, str]:
    """คืนพจนานุกรม Design Tokens ของธีม Dark หรือ Light (รองรับ system)"""
    resolved = _CURRENT_THEME if theme_name is None else resolve_theme_mode(theme_name, app=app)
    return dict(THEME_TOKENS.get(resolved, THEME_TOKENS["dark"]))


def get_severity_colors(theme_name: str | None = None) -> dict[str, str]:
    """คืนชุดสีตามระดับความรุนแรงที่ผ่านเกณฑ์คอนทราสต์ WCAG AA ทั้ง Dark และ Light"""
    resolved = _CURRENT_THEME if theme_name is None else resolve_theme_mode(theme_name)
    if resolved == "light":
        return {
            "CRITICAL": "#B91C1C",
            "FAIL": "#B91C1C",
            "HIGH": "#B45309",
            "WARNING": "#B45309",
            "MEDIUM": "#6D28D9",
            "UNKNOWN": "#6D28D9",
            "PASS": "#047857",
            "OK": "#047857",
            "ONLINE": "#047857",
            "OPEN": "#0369A1",
            "INFO": "#0369A1",
        }
    return {
        "CRITICAL": "#F87171",
        "FAIL": "#F87171",
        "HIGH": "#FBBF24",
        "WARNING": "#FBBF24",
        "MEDIUM": "#A78BFA",
        "UNKNOWN": "#A78BFA",
        "PASS": "#34D399",
        "OK": "#34D399",
        "ONLINE": "#34D399",
        "OPEN": "#38BDF8",
        "INFO": "#38BDF8",
    }


def get_chart_palette(theme_name: str | None = None) -> tuple[str, ...]:
    """คืนชุดสีเส้นกราฟที่มีคอนทราสต์ชัดเจนทั้งบนพื้นหลัง Dark และ Light"""
    resolved = _CURRENT_THEME if theme_name is None else resolve_theme_mode(theme_name)
    if resolved == "light":
        return ("#0369A1", "#047857", "#B45309", "#6D28D9", "#B91C1C", "#0F766E")
    return ("#38BDF8", "#34D399", "#FBBF24", "#A78BFA", "#F87171", "#2DD4BF")


def get_node_colors(theme_name: str | None = None) -> dict[str, str]:
    """คืนชุดสีแยกประเภทโหนด Topology ตามธีม Dark/Light"""
    resolved = _CURRENT_THEME if theme_name is None else resolve_theme_mode(theme_name)
    if resolved == "light":
        return {
            "internet": "#0369A1",
            "gateway": "#0369A1",
            "router": "#0369A1",
            "switch": "#B45309",
            "network": "#B45309",
            "ap": "#6D28D9",
            "server": "#047857",
            "nas": "#047857",
            "camera": "#7E22CE",
            "iot": "#0F766E",
            "default": "#1D4ED8",
        }
    return {
        "internet": "#38BDF8",
        "gateway": "#38BDF8",
        "router": "#38BDF8",
        "switch": "#FBBF24",
        "network": "#FBBF24",
        "ap": "#A78BFA",
        "server": "#34D399",
        "nas": "#34D399",
        "camera": "#C084FC",
        "iot": "#2DD4BF",
        "default": "#60A5FA",
    }


def build_palette(theme_name: str) -> QPalette:
    """สร้าง QPalette ให้เข้ากับธีม dark หรือ light"""
    c = get_theme_tokens(theme_name)
    pal = QPalette()
    pal.setColor(QPalette.ColorRole.Window, QColor(c["bg"]))
    pal.setColor(QPalette.ColorRole.WindowText, QColor(c["text"]))
    pal.setColor(QPalette.ColorRole.Base, QColor(c["surface"]))
    pal.setColor(QPalette.ColorRole.AlternateBase, QColor(c["surface_alt"]))
    pal.setColor(QPalette.ColorRole.ToolTipBase, QColor(c["tooltip_bg"]))
    pal.setColor(QPalette.ColorRole.ToolTipText, QColor(c["tooltip_fg"]))
    pal.setColor(QPalette.ColorRole.Text, QColor(c["text"]))
    pal.setColor(QPalette.ColorRole.Button, QColor(c["surface_elevated"]))
    pal.setColor(QPalette.ColorRole.ButtonText, QColor(c["text"]))
    pal.setColor(QPalette.ColorRole.Highlight, QColor(c["primary_btn_bg"]))
    pal.setColor(QPalette.ColorRole.HighlightedText, QColor(c["primary_btn_text"]))
    pal.setColor(QPalette.ColorRole.PlaceholderText, QColor(c["muted"]))
    return pal


def build_stylesheet(theme_name: str) -> str:
    """สร้าง Qt QSS สไตล์ 2027 (Obsidian Telemetry / Porcelain Precision) โดยไม่มี QSS parse warnings"""
    c = get_theme_tokens(theme_name)
    return f"""
    QMainWindow, QWidget {{
        background-color: {c["bg"]};
        color: {c["text"]};
        font-size: 13px;
    }}
    QFrame#Sidebar {{
        background-color: {c["sidebar"]};
        border-right: 1px solid {c["border"]};
    }}
    QFrame#Card {{
        background-color: {c["surface"]};
        border: 1px solid {c["border"]};
        border-radius: 12px;
    }}
    QFrame#SubCard {{
        background-color: {c["surface_elevated"]};
        border: 1px solid {c["border"]};
        border-radius: 10px;
    }}
    QLabel, QCheckBox, QStackedWidget, QWidget#TransparentWrap {{
        background-color: transparent;
    }}
    QLabel#BrandTitle {{
        color: {c["accent_fg"]};
        font-size: 18px;
        font-weight: 700;
    }}
    QLabel#BetaBadge {{
        background-color: {c["beta_bg"]};
        color: {c["beta_fg"]};
        border: 1px solid {c["beta_bd"]};
        border-radius: 6px;
        padding: 1px 7px;
        font-size: 10px;
        font-weight: 700;
    }}
    QLabel#ThemePillBadge {{
        background-color: {c["surface_elevated"]};
        color: {c["text_secondary"]};
        border: 1px solid {c["border"]};
        border-radius: 10px;
        padding: 3px 10px;
        font-size: 11px;
        font-weight: 600;
    }}
    QLabel#PageTitle {{
        color: {c["text"]};
        font-size: 20px;
        font-weight: 700;
        padding-bottom: 2px;
    }}
    QLabel#MutedText {{
        color: {c["muted"]};
        font-size: 12px;
    }}
    QLabel#StatLabel {{
        color: {c["muted"]};
        font-size: 11px;
        font-weight: 700;
    }}
    QLabel#StatValue {{
        color: {c["text"]};
        font-size: 21px;
        font-weight: 700;
    }}
    QLabel#StatSub {{
        color: {c["accent_fg"]};
        font-size: 11px;
        font-weight: 600;
    }}
    QLabel#StatusBanner {{
        background-color: {c["banner_bg"]};
        color: {c["accent_hover"] if theme_name == "dark" else c["primary_btn_bg"]};
        border: 1px solid {c["banner_bd"]};
        border-radius: 8px;
        font-size: 12px;
        font-weight: 600;
        padding: 5px 10px;
    }}
    QListWidget#NavList {{
        background-color: transparent;
        border: none;
        outline: none;
        padding: 2px 0;
    }}
    QListWidget#NavList::item {{
        padding: 9px 12px;
        border-radius: 9px;
        border-left: 3px solid transparent;
        margin: 2px 0;
        color: {c["text_secondary"]};
        font-weight: 500;
    }}
    QListWidget#NavList::item:hover {{
        background-color: {c["nav_hover"]};
        color: {c["text"]};
    }}
    QListWidget#NavList::item:selected {{
        background-color: {c["nav_sel"]};
        border-left: 3px solid {c["accent"]};
        color: {c["accent_hover"] if theme_name == "dark" else c["primary_btn_bg"]};
        font-weight: 700;
    }}
    QPushButton {{
        background-color: {c["surface_elevated"]};
        color: {c["text"]};
        border: 1px solid {c["border"]};
        border-radius: 8px;
        padding: 7px 14px;
        font-weight: 600;
    }}
    QPushButton:hover {{
        background-color: {c["surface_hover"]};
        border-color: {c["border_focus"]};
    }}
    QPushButton:pressed {{
        background-color: {c["surface_alt"]};
    }}
    QPushButton:disabled {{
        color: {c["muted"]};
        background-color: {c["surface_alt"]};
        border-color: {c["border_subtle"]};
    }}
    QPushButton#PrimaryBtn {{
        background-color: {c["primary_btn_bg"]};
        color: {c["primary_btn_text"]};
        border: 1px solid {c["primary_btn_bg"]};
        font-weight: 700;
    }}
    QPushButton#PrimaryBtn:hover {{
        background-color: {c["primary_btn_hover"]};
        border-color: {c["primary_btn_hover"]};
    }}
    QPushButton#DangerBtn {{
        background-color: {c["danger_bg"]};
        color: {c["danger_fg"]};
        border: 1px solid {c["danger_bd"]};
        font-weight: 700;
    }}
    QPushButton#DangerBtn:hover {{
        border-color: {c["danger"]};
    }}
    QPushButton#AccentBtn {{
        background-color: {c["emerald"]};
        color: {c["emerald_text"]};
        border: 1px solid {c["emerald"]};
        font-weight: 700;
    }}
    QPushButton#AccentBtn:hover {{
        background-color: {c["emerald_hover"]};
        border-color: {c["emerald_hover"]};
    }}
    QPushButton#PillBtn {{
        background-color: {c["surface_elevated"]};
        color: {c["text_secondary"]};
        border: 1px solid {c["border"]};
        border-radius: 14px;
        padding: 5px 14px;
    }}
    QPushButton#PillBtn:hover {{
        color: {c["text"]};
        border-color: {c["border_focus"]};
    }}
    QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox, QPlainTextEdit, QTextEdit {{
        background-color: {c["surface_elevated"]};
        color: {c["text"]};
        border: 1px solid {c["border"]};
        border-radius: 8px;
        padding: 6px 10px;
        selection-background-color: {c["primary_btn_bg"]};
        selection-color: {c["primary_btn_text"]};
    }}
    QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QDoubleSpinBox:focus, QPlainTextEdit:focus, QTextEdit:focus {{
        border: 1.5px solid {c["border_focus"]};
        background-color: {c["surface"]};
    }}
    QSpinBox, QDoubleSpinBox {{
        padding: 4px 20px 4px 10px;
        min-height: 22px;
    }}
    QComboBox::drop-down {{
        border: none;
        width: 24px;
    }}
    QComboBox QAbstractItemView {{
        background-color: {c["surface"]};
        color: {c["text"]};
        border: 1px solid {c["border"]};
        selection-background-color: {c["nav_sel"]};
        selection-color: {c["text"]};
        outline: none;
    }}
    QCheckBox {{
        spacing: 7px;
        color: {c["text_secondary"]};
    }}
    QCheckBox::indicator {{
        width: 16px;
        height: 16px;
        border-radius: 4px;
        border: 1.5px solid {c["border"]};
        background-color: {c["surface_elevated"]};
    }}
    QCheckBox::indicator:hover {{
        border-color: {c["border_focus"]};
    }}
    QCheckBox::indicator:checked {{
        background-color: {c["primary_btn_bg"]};
        border-color: {c["primary_btn_bg"]};
    }}
    QTableWidget, QListWidget {{
        background-color: {c["surface"]};
        alternate-background-color: {c["surface_alt"]};
        color: {c["text"]};
        border: 1px solid {c["border"]};
        border-radius: 10px;
        gridline-color: {c["border_subtle"]};
        outline: none;
    }}
    QTableWidget::item {{
        padding: 5px 8px;
    }}
    QTableWidget::item:selected {{
        background-color: {c["nav_sel"]};
        color: {c["text"]};
    }}
    QHeaderView::section {{
        background-color: {c["surface_elevated"]};
        color: {c["muted"]};
        border: none;
        border-bottom: 1px solid {c["border"]};
        border-right: 1px solid {c["border_subtle"]};
        padding: 7px 10px;
        font-weight: 700;
        font-size: 11px;
    }}
    QTabWidget::pane {{
        border: 1px solid {c["border"]};
        border-radius: 10px;
        background-color: {c["surface"]};
        padding: 8px;
        top: -1px;
    }}
    QTabBar::tab {{
        background-color: {c["surface_elevated"]};
        color: {c["muted"]};
        border: 1px solid {c["border_subtle"]};
        border-radius: 8px;
        padding: 7px 15px;
        margin-right: 5px;
        margin-bottom: 4px;
        font-weight: 600;
    }}
    QTabBar::tab:hover {{
        color: {c["text"]};
        border-color: {c["border"]};
    }}
    QTabBar::tab:selected {{
        background-color: {c["nav_sel"]};
        color: {c["accent_hover"] if theme_name == "dark" else c["primary_btn_bg"]};
        border-color: {c["border_focus"]};
        font-weight: 700;
    }}
    QProgressBar {{
        background-color: {c["surface_elevated"]};
        border: 1px solid {c["border"]};
        border-radius: 6px;
        text-align: center;
        color: {c["text"]};
        min-height: 14px;
    }}
    QProgressBar::chunk {{
        background-color: {c["primary_btn_bg"]};
        border-radius: 5px;
    }}
    QSplitter::handle {{
        background-color: {c["splitter"]};
        width: 2px;
        height: 2px;
    }}
    QSplitter::handle:hover {{
        background-color: {c["border_focus"]};
    }}
    QScrollBar:vertical {{
        background-color: {c["scrollbar_bg"]};
        width: 10px;
        margin: 2px;
        border-radius: 5px;
    }}
    QScrollBar::handle:vertical {{
        background-color: {c["scrollbar_handle"]};
        min-height: 28px;
        border-radius: 5px;
    }}
    QScrollBar::handle:vertical:hover {{
        background-color: {c["scrollbar_handle_hover"]};
    }}
    QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
        height: 0px;
    }}
    QScrollBar:horizontal {{
        background-color: {c["scrollbar_bg"]};
        height: 10px;
        margin: 2px;
        border-radius: 5px;
    }}
    QScrollBar::handle:horizontal {{
        background-color: {c["scrollbar_handle"]};
        min-width: 28px;
        border-radius: 5px;
    }}
    QScrollBar::handle:horizontal:hover {{
        background-color: {c["scrollbar_handle_hover"]};
    }}
    QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
        width: 0px;
    }}
    QMenuBar {{
        background-color: {c["sidebar"]};
        color: {c["text"]};
        border-bottom: 1px solid {c["border_subtle"]};
        padding: 2px 6px;
    }}
    QMenuBar::item {{
        padding: 5px 10px;
        border-radius: 6px;
    }}
    QMenuBar::item:selected {{
        background-color: {c["nav_sel"]};
    }}
    QMenu {{
        background-color: {c["surface"]};
        color: {c["text"]};
        border: 1px solid {c["border"]};
        border-radius: 8px;
        padding: 4px;
    }}
    QMenu::item {{
        padding: 6px 18px;
        border-radius: 6px;
    }}
    QMenu::item:selected {{
        background-color: {c["nav_sel"]};
        color: {c["text"]};
    }}
    QToolTip {{
        background-color: {c["tooltip_bg"]};
        color: {c["tooltip_fg"]};
        border: 1px solid {c["border"]};
        border-radius: 6px;
        padding: 5px 8px;
        font-size: 12px;
    }}
    QScrollArea {{
        border: none;
        background-color: transparent;
    }}
    """


def apply_theme(app: QApplication, mode: str = "system") -> str:
    """ปรับใช้ธีมกับ QApplication และคืนชื่อธีมที่ใช้จริง (dark/light)"""
    global _CURRENT_THEME
    resolved = resolve_theme_mode(mode, app=app)
    _CURRENT_THEME = resolved
    app.setStyle("Fusion")
    app.setFont(ui_font(13))
    app.setPalette(build_palette(resolved))
    app.setStyleSheet(build_stylesheet(resolved))
    return resolved


def create_infinity_pixmap(size: int = 128) -> QPixmap:
    """วาดโลโก้ Infinity (∞) เรืองแสง Cyan→Emerald→Indigo บนพื้นหลัง Dark Navy"""
    px = max(16, int(size))
    pm = QPixmap(px, px)
    pm.fill(Qt.GlobalColor.transparent)

    painter = QPainter(pm)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

    margin = px * 0.05
    rect = QRectF(margin, margin, px - 2 * margin, px - 2 * margin)
    corner = px * 0.24

    bg_grad = QLinearGradient(0, 0, 0, px)
    bg_grad.setColorAt(0.0, QColor("#060B16"))
    bg_grad.setColorAt(1.0, QColor("#122140"))
    painter.setBrush(bg_grad)
    painter.setPen(QPen(QColor("#2B6CB0"), max(1.2, px * 0.018)))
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
    inf_grad.setColorAt(0.0, QColor("#38BDF8"))
    inf_grad.setColorAt(0.5, QColor("#34D399"))
    inf_grad.setColorAt(1.0, QColor("#818CF8"))

    glow_pen = QPen(
        inf_grad,
        max(3.5, px * 0.145),
        Qt.PenStyle.SolidLine,
        Qt.PenCapStyle.RoundCap,
        Qt.PenJoinStyle.RoundJoin,
    )
    painter.setOpacity(0.28)
    painter.setPen(glow_pen)
    painter.setBrush(Qt.BrushStyle.NoBrush)
    painter.drawPath(path)

    painter.setOpacity(1.0)
    main_pen = QPen(
        inf_grad,
        max(2.2, px * 0.088),
        Qt.PenStyle.SolidLine,
        Qt.PenCapStyle.RoundCap,
        Qt.PenJoinStyle.RoundJoin,
    )
    painter.setPen(main_pen)
    painter.drawPath(path)

    dot_r = max(1.6, px * 0.036)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor("#38BDF8"))
    painter.drawEllipse(QPointF(cx - rx * 0.62, cy), dot_r, dot_r)
    painter.setBrush(QColor("#34D399"))
    painter.drawEllipse(QPointF(cx + rx * 0.62, cy), dot_r, dot_r)

    painter.end()
    return pm


def create_infinity_icon(size: int = 128) -> QIcon:
    """สร้าง QIcon รูป Infinity สำหรับ Window, Dock และ System Tray"""
    icon = QIcon()
    for sz in sorted({16, 32, 48, 64, max(16, int(size)), 256}):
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
