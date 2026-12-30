#!/usr/bin/env python3
"""
NE_Scan Desktop — Main Native Window (PySide6 / Qt 6)
=====================================================
หน้าต่างหลักแบบ Standalone Native Widgets พร้อม Infinity branding,
System/Dark/Light theme, System Tray/Menu Bar background mode, QSettings,
Embedded Console (SCP/Monitor) และครบทุกเครื่องมือเทียบเท่า CLI
"""

from __future__ import annotations

import os
from typing import Any, Callable

from PySide6.QtCore import QRectF, Qt, QThreadPool, QTimer
from PySide6.QtGui import (
    QAction,
    QCloseEvent,
    QColor,
    QFont,
    QLinearGradient,
    QPainter,
    QPaintEvent,
    QPen,
    QResizeEvent,
    QShowEvent,
)
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QStackedWidget,
    QSystemTrayIcon,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

import mac_ip_db
import ne_paths
import ne_version
import updater
from ne_desktop.report_viewer import NativeReportViewerWidget
from ne_desktop.theme import (
    apply_theme,
    create_infinity_icon,
    create_infinity_pixmap,
    get_current_theme,
    get_theme_tokens,
    load_ui_settings,
    mono_font,
    save_ui_settings,
    ui_font,
)
from ne_desktop.toolkit_tabs import (
    ToolkitDomainWidget,
    build_diagnostics_tab,
    build_dns_ipam_tab,
    build_netops_tab,
    build_snmp_tab,
)
from ne_desktop.topology_view import TopologyTabWidget
from ne_desktop.widgets import (
    ConsolePanelWidget,
    LineChartWidget,
    RadialGaugeWidget,
    ResultsTableWidget,
)
from ne_desktop.workers import (
    FunctionWorker,
    TERMINAL_TOOLS,
    export_port_scan_pdf_task,
    get_api_key_status_task,
    get_system_status,
    open_in_terminal,
    perform_lookup,
    run_net_device_audit_task,
    run_network_scan_task,
    run_port_scan_task,
    run_quick_full_scan_task,
    run_vuln_scan_task,
    run_windows_audit_task,
    save_api_keys_task,
    save_network_scan_csv,
    update_ipinfo_db_task,
)


class StartupInfinityOverlay(QWidget):
    """Non-blocking glassmorphic Infinity (∞) badge shown once when the desktop window opens."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setFixedSize(340, 92)
        self._opacity = 1.0
        self._emblem = create_infinity_pixmap(54)

        self._hold_timer = QTimer(self)
        self._hold_timer.setSingleShot(True)
        self._hold_timer.timeout.connect(self._on_hold_timeout)

        self._fade_timer = QTimer(self)
        self._fade_timer.setInterval(40)
        self._fade_timer.timeout.connect(self._on_fade_tick)

    def start(self, duration_ms: int = 2200) -> None:
        """Show the overlay immediately and schedule a smooth non-blocking fade-out."""
        self._hold_timer.stop()
        self._fade_timer.stop()
        self._opacity = 1.0
        self.show()
        self.raise_()
        self.update()
        self._hold_timer.start(max(0, int(duration_ms)))

    def _on_hold_timeout(self) -> None:
        self._fade_timer.start()

    def _on_fade_tick(self) -> None:
        self._opacity = max(0.0, self._opacity - 0.1)
        if self._opacity <= 0.01:
            self._fade_timer.stop()
            self._opacity = 0.0
            self.hide()
            return
        self.update()

    def dismiss(self, immediate: bool = True) -> None:
        """Stop startup timers and hide immediately (or trigger smooth fade-out)."""
        self._hold_timer.stop()
        if immediate:
            self._fade_timer.stop()
            self._opacity = 0.0
            self.hide()
            return
        if self.isVisible() and not self._fade_timer.isActive():
            self._fade_timer.start()

    def paintEvent(self, event: QPaintEvent) -> None:  # noqa: N802
        if self._opacity <= 0.0:
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)
        painter.setOpacity(self._opacity)

        theme_name = get_current_theme()
        tokens = get_theme_tokens(theme_name)
        rect = QRectF(2.0, 2.0, self.width() - 4.0, self.height() - 4.0)
        radius = 14.0

        glow_grad = QLinearGradient(rect.topLeft(), rect.bottomRight())
        glow_grad.setColorAt(0.0, QColor(56, 189, 248, 80))
        glow_grad.setColorAt(0.5, QColor(52, 211, 153, 75))
        glow_grad.setColorAt(1.0, QColor(129, 140, 248, 80))
        painter.setPen(QPen(glow_grad, 4.0))
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawRoundedRect(rect, radius, radius)

        bg_grad = QLinearGradient(rect.topLeft(), rect.bottomLeft())
        if theme_name == "light":
            bg_grad.setColorAt(0.0, QColor(255, 255, 255, 238))
            bg_grad.setColorAt(1.0, QColor(238, 243, 250, 242))
        else:
            bg_grad.setColorAt(0.0, QColor(22, 34, 60, 232))
            bg_grad.setColorAt(1.0, QColor(11, 17, 32, 240))

        border_grad = QLinearGradient(rect.topLeft(), rect.bottomRight())
        border_grad.setColorAt(0.0, QColor("#38BDF8"))
        border_grad.setColorAt(0.55, QColor("#34D399"))
        border_grad.setColorAt(1.0, QColor("#818CF8"))
        painter.setPen(QPen(border_grad, 1.4))
        painter.setBrush(bg_grad)
        painter.drawRoundedRect(rect, radius, radius)

        emblem_y = int((self.height() - self._emblem.height()) / 2)
        painter.drawPixmap(16, emblem_y, self._emblem)

        text_x = 82
        max_w = self.width() - text_x - 14

        title_font = ui_font(14, QFont.Weight.Bold)
        painter.setFont(title_font)
        painter.setPen(QColor(tokens["text"]))
        title_txt = "∞ NE_Scan"
        painter.drawText(QRectF(text_x, 18, max_w, 24), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, title_txt)

        title_w = painter.fontMetrics().horizontalAdvance(title_txt)
        ver_font = mono_font(10, QFont.Weight.DemiBold)
        painter.setFont(ver_font)
        ver_txt = ne_version.format_version_banner()
        painter.setPen(QColor(tokens["accent_fg"]))
        painter.drawText(
            QRectF(text_x + title_w + 8, 19, max(40.0, max_w - title_w - 8), 22),
            Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
            ver_txt,
        )

        sub_font = ui_font(9, QFont.Weight.Medium)
        painter.setFont(sub_font)
        painter.setPen(QColor(tokens["muted"]))
        sub_txt = painter.fontMetrics().elidedText(
            "Standalone Native Desktop · Zero-Dep Core",
            Qt.TextElideMode.ElideRight,
            max_w,
        )
        painter.drawText(QRectF(text_x, 46, max_w, 24), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, sub_txt)
        painter.end()


class NEScanMainWindow(QMainWindow):
    """หน้าต่างหลักของ NE_Scan Standalone Native Desktop Application"""

    def __init__(self, app: QApplication, initial_theme: str | None = None) -> None:
        super().__init__()
        self.app = app
        self.pool = QThreadPool.globalInstance()
        self._active_workers: list[FunctionWorker] = []
        self._force_quit = False
        self._startup_overlay_shown = False
        self._last_net_results: list[dict[str, Any]] = []
        self._last_port_scan: dict[str, Any] = {}

        settings = load_ui_settings()
        self._theme_mode = initial_theme or str(settings.get("theme", "system"))
        apply_theme(self.app, self._theme_mode)

        title = f"{ne_version.display_app_name()} {ne_version.format_version_banner()}"
        self.setWindowTitle(title)
        self.setWindowIcon(create_infinity_icon(128))
        self.resize(1280, 820)
        geom = settings.get("geometry")
        if geom is not None:
            self.restoreGeometry(geom)

        self._build_ui()
        self._build_menu_bar()
        self._build_tray_icon()
        self.refresh_dashboard_status()
        self.report_viewer.refresh_files()

    def _submit(
        self,
        fn: Callable[..., Any],
        on_done: Callable[[Any], None],
        on_error: Callable[[str], None],
        *args: Any,
        **kwargs: Any,
    ) -> None:
        worker = FunctionWorker(fn, *args, **kwargs)
        self._active_workers.append(worker)

        def _ok(res: Any) -> None:
            if worker in self._active_workers:
                self._active_workers.remove(worker)
            on_done(res)

        def _err(msg: str) -> None:
            if worker in self._active_workers:
                self._active_workers.remove(worker)
            on_error(msg)

        worker.signals.finished.connect(_ok)
        worker.signals.error.connect(_err)
        self.pool.start(worker)

    def _build_ui(self) -> None:
        root = QWidget()
        root_lay = QHBoxLayout(root)
        root_lay.setContentsMargins(0, 0, 0, 0)
        root_lay.setSpacing(0)

        # Sidebar
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(252)
        s_lay = QVBoxLayout(sidebar)
        s_lay.setContentsMargins(14, 18, 14, 14)
        s_lay.setSpacing(10)

        brand_row = QHBoxLayout()
        brand_row.setSpacing(10)
        logo = QLabel()
        logo.setPixmap(create_infinity_pixmap(42))
        brand_row.addWidget(logo)
        brand_col = QVBoxLayout()
        brand_col.setSpacing(2)
        name_row = QHBoxLayout()
        brand_title = QLabel("NE_Scan")
        brand_title.setObjectName("BrandTitle")
        name_row.addWidget(brand_title)
        if ne_version.is_beta():
            beta_lbl = QLabel("BETA")
            beta_lbl.setObjectName("BetaBadge")
            name_row.addWidget(beta_lbl)
        name_row.addStretch()
        sub_lbl = QLabel(f"v{ne_version.__version__}")
        sub_lbl.setObjectName("MutedText")
        brand_col.addLayout(name_row)
        brand_col.addWidget(sub_lbl)
        brand_row.addLayout(brand_col)
        s_lay.addLayout(brand_row)

        self.nav_list = QListWidget()
        self.nav_list.setObjectName("NavList")
        nav_labels = [
            "🏠 Dashboard",
            "🌐 Network Scanner",
            "🔍 Port Scanner (TCP/UDP)",
            "🛡️ Security & Audits",
            "🗺️ Topology Map",
            "🔎 IP / MAC / VLSM Lookup",
            "🩺 Diagnostics (Ping/Trace)",
            "📡 SNMP, MIB & Switch",
            "🌍 DNS, WHOIS & IPAM",
            "🧰 Syslog, Flow & Config",
            "🔌 Services & Terminal",
            "📄 Native Report Viewer",
        ]
        self.nav_list.addItems(nav_labels)
        self.nav_list.setCurrentRow(0)
        s_lay.addWidget(self.nav_list, 1)

        theme_row = QHBoxLayout()
        theme_lbl = QLabel("ธีม:")
        theme_lbl.setObjectName("MutedText")
        self.theme_combo = QComboBox()
        self.theme_combo.addItems(["system", "dark", "light"])
        self.theme_combo.setCurrentText(self._theme_mode)
        theme_row.addWidget(theme_lbl)
        theme_row.addWidget(self.theme_combo, 1)
        s_lay.addLayout(theme_row)

        self.quit_btn = QPushButton("ปิดโปรแกรม (Quit)")
        self.quit_btn.setObjectName("DangerBtn")
        s_lay.addWidget(self.quit_btn)

        # Stacked main pages
        self.pages = QStackedWidget()
        self.page_wrap = QWidget()
        p_lay = QVBoxLayout(self.page_wrap)
        p_lay.setContentsMargins(20, 18, 20, 18)
        p_lay.setSpacing(8)
        p_lay.addWidget(self.pages)

        self.pages.addWidget(self._build_dashboard_tab())
        self.pages.addWidget(self._build_network_tab())
        self.pages.addWidget(self._build_port_tab())
        self.pages.addWidget(self._build_security_tab())
        self.topology_tab = TopologyTabWidget(self.pool)
        self.pages.addWidget(self.topology_tab)
        self.pages.addWidget(self._build_lookup_tab())
        self.diag_tab = build_diagnostics_tab(self.pool)
        self.snmp_tab = build_snmp_tab(self.pool)
        self.dns_tab = build_dns_ipam_tab(self.pool)
        self.netops_tab = build_netops_tab(self.pool)
        self.pages.addWidget(self.diag_tab)
        self.pages.addWidget(self.snmp_tab)
        self.pages.addWidget(self.dns_tab)
        self.pages.addWidget(self.netops_tab)
        self.pages.addWidget(self._build_services_tab())
        self.report_viewer = NativeReportViewerWidget()
        self.pages.addWidget(self.report_viewer)

        root_lay.addWidget(sidebar)
        root_lay.addWidget(self.page_wrap, 1)
        self.setCentralWidget(root)

        self.startup_overlay = StartupInfinityOverlay(self.centralWidget())
        self.startup_overlay.hide()
        self._reposition_startup_overlay()

        self.nav_list.currentRowChanged.connect(self._on_tab_changed)
        self.theme_combo.currentTextChanged.connect(self.set_theme_mode)
        self.quit_btn.clicked.connect(self.quit_application)

    def _build_menu_bar(self) -> None:
        menubar = self.menuBar()
        file_menu = menubar.addMenu("File")
        quit_act = QAction("Quit NE_Scan", self)
        quit_act.setShortcut("Ctrl+Q")
        quit_act.triggered.connect(self.quit_application)
        file_menu.addAction(quit_act)

        view_menu = menubar.addMenu("View")
        for mode in ("system", "dark", "light"):
            act = QAction(f"Theme: {mode.title()}", self)
            act.triggered.connect(lambda _checked=False, m=mode: self.set_theme_mode(m))
            view_menu.addAction(act)

    def _build_tray_icon(self) -> None:
        self.tray_icon = QSystemTrayIcon(create_infinity_icon(64), self)
        self.tray_icon.setToolTip(f"{ne_version.display_app_name()} — Standalone Desktop")
        tray_menu = QMenu(self)
        show_act = QAction("Show NE_Scan", self)
        show_act.triggered.connect(self.restore_window)
        quit_act = QAction("Quit NE_Scan", self)
        quit_act.triggered.connect(self.quit_application)
        tray_menu.addAction(show_act)
        tray_menu.addSeparator()
        tray_menu.addAction(quit_act)
        self.tray_icon.setContextMenu(tray_menu)
        self.tray_icon.activated.connect(self._on_tray_activated)
        if QSystemTrayIcon.isSystemTrayAvailable():
            self.tray_icon.show()

    def _on_tray_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason in (
            QSystemTrayIcon.ActivationReason.Trigger,
            QSystemTrayIcon.ActivationReason.DoubleClick,
        ):
            self.restore_window()

    def restore_window(self) -> None:
        """ดึงหน้าต่างแอพกลับมาจาก Menu Bar / System Tray"""
        self.show()
        self.raise_()
        self.activateWindow()

    def _on_tab_changed(self, index: int) -> None:
        self.pages.setCurrentIndex(index)
        if index == 11:
            self.report_viewer.refresh_files()

    def set_theme_mode(self, mode: str) -> str:
        """เปลี่ยนธีมของแอพและกระจายการอัปเดตไปยัง custom widgets, topology และตารางทั้งหมด"""
        resolved = apply_theme(self.app, mode)
        self._theme_mode = mode
        if self.theme_combo.currentText() != mode:
            self.theme_combo.blockSignals(True)
            self.theme_combo.setCurrentText(mode)
            self.theme_combo.blockSignals(False)
        if hasattr(self, "theme_badge_lbl"):
            self.theme_badge_lbl.setText(get_theme_tokens(resolved)["name"])
        self.topology_tab.apply_theme(resolved)
        self.report_viewer.apply_theme(resolved)
        for td in self.findChildren(ToolkitDomainWidget):
            td.apply_theme(resolved)
        for tbl in self.findChildren(ResultsTableWidget):
            tbl.refresh_theme(resolved)
        for chart in self.findChildren(LineChartWidget):
            chart.update()
        for gauge in self.findChildren(RadialGaugeWidget):
            gauge.update()
        save_ui_settings(theme=mode)
        return resolved

    def _build_dashboard_tab(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setSpacing(14)

        hdr = QHBoxLayout()
        hdr_col = QVBoxLayout()
        hdr_col.setSpacing(2)
        t = QLabel(f"ภาพรวมระบบ {ne_version.display_app_name()}")
        t.setObjectName("PageTitle")
        s = QLabel("Standalone Native Desktop App (PySide6 / Qt 6) — macOS · Windows · Linux · ไม่ต้องเปิด Browser")
        s.setObjectName("MutedText")
        hdr_col.addWidget(t)
        hdr_col.addWidget(s)
        hdr.addLayout(hdr_col, 1)
        self.theme_badge_lbl = QLabel(get_theme_tokens(self._theme_mode, app=self.app)["name"])
        self.theme_badge_lbl.setObjectName("ThemePillBadge")
        hdr.addWidget(self.theme_badge_lbl, 0, Qt.AlignmentFlag.AlignTop)
        lay.addLayout(hdr)

        stats_grid = QGridLayout()
        stats_grid.setSpacing(12)
        self._dash_stats: dict[str, tuple[QLabel, QLabel]] = {}
        for idx, (key, title) in enumerate((("ip", "LOCAL IP"), ("subnet", "DEFAULT SUBNET"), ("oui", "OUI DATABASE"), ("intel", "IP INTELLIGENCE"))):
            card = QFrame()
            card.setObjectName("Card")
            cl = QVBoxLayout(card)
            cl.setContentsMargins(14, 12, 14, 12)
            cl.setSpacing(4)
            lbl_h = QLabel(title)
            lbl_h.setObjectName("StatLabel")
            lbl_v = QLabel("-")
            lbl_v.setObjectName("StatValue")
            lbl_sub = QLabel("-")
            lbl_sub.setObjectName("StatSub")
            cl.addWidget(lbl_h)
            cl.addWidget(lbl_v)
            cl.addWidget(lbl_sub)
            self._dash_stats[key] = (lbl_v, lbl_sub)
            stats_grid.addWidget(card, 0, idx)
        lay.addLayout(stats_grid)

        quick = QFrame()
        quick.setObjectName("Card")
        ql = QVBoxLayout(quick)
        ql.setContentsMargins(14, 12, 14, 12)
        ql.setSpacing(8)
        qh = QLabel("เริ่มต้นใช้งานด่วน (Quick Actions)")
        qh.setObjectName("StatLabel")
        ql.addWidget(qh)
        qrow = QHBoxLayout()
        qrow.setSpacing(10)
        b_net = QPushButton("สแกนหาอุปกรณ์ใน LAN")
        b_net.setObjectName("PrimaryBtn")
        b_net.clicked.connect(lambda: self.nav_list.setCurrentRow(1))
        b_map = QPushButton("สร้างแผนผัง Topology")
        b_map.clicked.connect(lambda: self.nav_list.setCurrentRow(4))
        b_lk = QPushButton("ค้นหา IP / MAC / VLSM")
        b_lk.clicked.connect(lambda: self.nav_list.setCurrentRow(5))
        b_rep = QPushButton("เปิด Report Viewer")
        b_rep.clicked.connect(lambda: self.nav_list.setCurrentRow(11))
        for b in (b_net, b_map, b_lk, b_rep):
            qrow.addWidget(b)
        ql.addLayout(qrow)
        self.dash_hint = QLabel("")
        self.dash_hint.setObjectName("MutedText")
        ql.addWidget(self.dash_hint)
        lay.addWidget(quick)

        upd = QFrame()
        upd.setObjectName("Card")
        ul = QVBoxLayout(upd)
        ul.setContentsMargins(14, 12, 14, 12)
        ul.setSpacing(8)
        uh = QLabel("🔄 App Update (Git / GitHub)")
        uh.setObjectName("StatLabel")
        ul.addWidget(uh)
        urow = QHBoxLayout()
        urow.setSpacing(10)
        self.chan_combo = QComboBox()
        self.chan_combo.addItems(["stable", "beta"])
        self.chan_combo.setCurrentText(updater.load_update_channel())
        btn_set_ch = QPushButton("บันทึก Channel")
        btn_chk = QPushButton("ตรวจสอบอัปเดต")
        btn_app = QPushButton("อัปเดตและ Rebuild App")
        btn_app.setObjectName("AccentBtn")
        urow.addWidget(QLabel("ช่องอัปเดต:"))
        urow.addWidget(self.chan_combo)
        urow.addWidget(btn_set_ch)
        urow.addWidget(btn_chk)
        urow.addWidget(btn_app)
        urow.addStretch()
        ul.addLayout(urow)
        self.update_msg = QLabel("พร้อมตรวจสอบเวอร์ชันล่าสุด")
        self.update_msg.setObjectName("StatusBanner")
        ul.addWidget(self.update_msg)
        lay.addWidget(upd)
        lay.addStretch()

        btn_set_ch.clicked.connect(self._apply_channel_change)
        btn_chk.clicked.connect(self._check_update)
        btn_app.clicked.connect(self._apply_update)
        return page

    def refresh_dashboard_status(self) -> None:
        st = get_system_status()
        self._dash_stats["ip"][0].setText(st["local_ip"])
        self._dash_stats["ip"][1].setText(st["ip_scope"])
        self._dash_stats["subnet"][0].setText(st["default_subnet"])
        self._dash_stats["subnet"][1].setText(st["os"])
        self._dash_stats["oui"][0].setText(f"{st['oui_builtin'] + st['oui_cached']:,}")
        self._dash_stats["oui"][1].setText(f"{st['unique_vendors']} vendors (DB {st['db_updated']})")
        self._dash_stats["intel"][0].setText(str(st["special_ip_ranges"] + st["known_ip_services"]))
        self._dash_stats["intel"][1].setText(f"{st['special_ip_ranges']} RFC · {st['known_ip_services']} services")
        self.dash_hint.setText(f"Output folder: {st['output_dir']}")
        if not self.net_target.text():
            self.net_target.setText(st["default_subnet"])
        if not self.topology_tab.target_input.text():
            self.topology_tab.target_input.setText(st["default_subnet"])

    def _apply_channel_change(self) -> None:
        target = self.chan_combo.currentText()
        if target == "beta":
            ans = QMessageBox.question(
                self,
                "Beta Channel",
                "ยืนยันเปลี่ยนเป็นช่อง Beta (Pre-release) หรือไม่?",
            )
            if ans != QMessageBox.StandardButton.Yes:
                self.chan_combo.setCurrentText("stable")
                return
        updater.save_update_channel(target)
        self.update_msg.setText(f"✅ เปลี่ยนช่องรับอัปเดตเป็น {target}")

    def _check_update(self) -> None:
        self.update_msg.setText("⏳ กำลังตรวจสอบอัปเดต...")
        self._submit(
            updater.check_github_update,
            lambda d: self.update_msg.setText(
                f"🆕 มีอัปเดตใหม่: {d.get('latest_version')}"
                if d.get("update_available")
                else f"✅ เวอร์ชันล่าสุดแล้ว ({d.get('current_version')})"
            )
            if d.get("ok")
            else self.update_msg.setText(f"❌ {d.get('error', 'Check failed')}"),
            lambda e: self.update_msg.setText(f"❌ {e}"),
        )

    def _apply_update(self) -> None:
        self.update_msg.setText("⏳ กำลังอัปเดตจาก Git/GitHub...")
        self._submit(
            updater.apply_git_update,
            lambda r: self.update_msg.setText(("✅ " if r.get("ok") else "❌ ") + str(r.get("message") or r.get("error") or "Done")),
            lambda e: self.update_msg.setText(f"❌ {e}"),
        )

    def _build_network_tab(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        t = QLabel("🌐 Network Scanner")
        t.setObjectName("PageTitle")
        lay.addWidget(t)
        card = QFrame()
        card.setObjectName("Card")
        row = QHBoxLayout(card)
        self.net_target = QLineEdit()
        self.net_target.setPlaceholderText("192.168.1.0/24")
        self.net_name = QLineEdit()
        self.net_name.setPlaceholderText("ชื่อเครือข่าย (optional)")
        self.net_threads = QSpinBox()
        self.net_threads.setRange(1, 500)
        self.net_threads.setValue(100)
        self.net_autosave = QCheckBox("Auto-save CSV")
        self.net_autosave.setChecked(True)
        btn = QPushButton("เริ่มสแกน")
        btn.setObjectName("PrimaryBtn")
        btn_save = QPushButton("💾 Save CSV")
        for w in (self.net_target, self.net_name, self.net_threads, self.net_autosave, btn, btn_save):
            row.addWidget(w)
        lay.addWidget(card)
        self.net_msg = QLabel("พร้อมสแกน")
        self.net_msg.setObjectName("StatusBanner")
        lay.addWidget(self.net_msg)
        self.net_table = ResultsTableWidget("อุปกรณ์ที่พบ")
        lay.addWidget(self.net_table, 1)

        btn.clicked.connect(self._run_net_scan)
        btn_save.clicked.connect(self._save_net_csv)
        return page

    def _run_net_scan(self) -> None:
        self.net_msg.setText("⏳ กำลังสแกนเครือข่าย...")
        self._submit(
            run_network_scan_task,
            self._on_net_done,
            lambda e: self.net_msg.setText(f"❌ {e}"),
            self.net_target.text().strip(),
            self.net_threads.value(),
            self.net_autosave.isChecked(),
            self.net_name.text().strip(),
        )

    def _on_net_done(self, res: dict[str, Any]) -> None:
        self._last_net_results = res.get("results") or []
        self.net_table.set_rows(self._last_net_results)
        f = f" · บันทึกที่ {res['file']}" if res.get("file") else ""
        self.net_msg.setText(f"✅ พบ {res.get('count', 0)} อุปกรณ์{f}")

    def _save_net_csv(self) -> None:
        if not self._last_net_results:
            return
        res = save_network_scan_csv(self._last_net_results, self.net_name.text().strip())
        self.net_msg.setText(f"✅ บันทึก CSV แล้ว: {res['file']}")

    def _build_port_tab(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        t = QLabel("🔍 Port Scanner (TCP / UDP)")
        t.setObjectName("PageTitle")
        lay.addWidget(t)
        card = QFrame()
        card.setObjectName("Card")
        row = QHBoxLayout(card)
        self.port_target = QLineEdit()
        self.port_target.setPlaceholderText("Target IP")
        self.port_preset = QComboBox()
        self.port_preset.addItems(["quick", "common", "web", "camera", "database", "remote", "mail", "iot", "custom"])
        self.port_custom = QLineEdit()
        self.port_custom.setPlaceholderText("Custom: 22,80,443,8000-8010")
        self.port_udp = QCheckBox("รวม UDP Scan")
        btn = QPushButton("เริ่มสแกน")
        btn.setObjectName("PrimaryBtn")
        self.port_pdf_btn = QPushButton("📄 Export PDF")
        for w in (self.port_target, self.port_preset, self.port_custom, self.port_udp, btn, self.port_pdf_btn):
            row.addWidget(w)
        lay.addWidget(card)
        self.port_msg = QLabel("พร้อมสแกน")
        self.port_msg.setObjectName("StatusBanner")
        lay.addWidget(self.port_msg)
        self.port_table = ResultsTableWidget("ผลสแกน TCP")
        self.udp_table = ResultsTableWidget("ผลสแกน UDP")
        tabs = QTabWidget()
        tabs.addTab(self.port_table, "TCP Ports")
        tabs.addTab(self.udp_table, "UDP Ports")
        lay.addWidget(tabs, 1)
        btn.clicked.connect(self._run_port_scan)
        self.port_pdf_btn.clicked.connect(lambda: self._export_port_pdf())
        return page

    def _run_port_scan(self) -> None:
        self.port_msg.setText("⏳ กำลังสแกนพอร์ต...")
        self._submit(
            run_port_scan_task,
            self._on_port_done,
            lambda e: self.port_msg.setText(f"❌ {e}"),
            self.port_target.text().strip(),
            self.port_preset.currentText(),
            self.port_custom.text().strip(),
            self.port_udp.isChecked(),
        )

    def _on_port_done(self, res: dict[str, Any]) -> None:
        self._last_port_scan = dict(res)
        self.port_table.set_rows(res.get("results") or [])
        self.udp_table.set_rows(res.get("udp_results") or [])
        self.port_msg.setText(f"✅ พบ TCP {res.get('count', 0)} พอร์ต" + (f" / UDP {res.get('udp_count', 0)} พอร์ต" if "udp_count" in res else ""))

    def _export_port_pdf(self, out_path: str | None = None) -> str:
        if not self._last_port_scan:
            self.port_msg.setText("⚠️ กรุณาสแกนพอร์ตก่อนส่งออก PDF")
            return ""
        target = out_path
        if not target:
            ne_paths.ensure_dir(ne_paths.OUTPUT_DIR)
            default_pdf = os.path.join(ne_paths.OUTPUT_DIR, "port_scan_report.pdf")
            target, _ = QFileDialog.getSaveFileName(self, "Export Port Scan PDF", default_pdf, "PDF Files (*.pdf)")
        if not target:
            return ""
        res = export_port_scan_pdf_task(
            self._last_port_scan.get("target") or self.port_target.text().strip() or "target",
            self._last_port_scan.get("results") or [],
            udp_results=self._last_port_scan.get("udp_results"),
            preset=str(self._last_port_scan.get("preset") or self.port_preset.currentText()),
            output_path=target,
        )
        self.port_msg.setText(f"✅ บันทึก PDF แล้ว: {res['file']}")
        return str(res["path"])

    def _build_security_tab(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        t = QLabel("🛡️ Security Scan & Audits")
        t.setObjectName("PageTitle")
        lay.addWidget(t)
        card = QFrame()
        card.setObjectName("Card")
        cl = QVBoxLayout(card)
        r1 = QHBoxLayout()
        self.vuln_target = QLineEdit()
        self.vuln_target.setPlaceholderText("Target IP เช่น 192.168.1.100")
        b_vuln = QPushButton("🛡️ Vulnerability Scan")
        b_vuln.setObjectName("PrimaryBtn")
        b_qf = QPushButton("⚡ Quick Full Scan")
        for w in (self.vuln_target, b_vuln, b_qf):
            r1.addWidget(w)
        r2 = QHBoxLayout()
        self.nd_mode = QComboBox()
        self.nd_mode.addItems(["audit", "dict"])
        self.nd_rw = QCheckBox("test_rw")
        self.nd_perm = QCheckBox("permute")
        b_nd = QPushButton("🛜 Network Device Audit")
        b_win = QPushButton("🪟 Windows Hardening Audit")
        for w in (self.nd_mode, self.nd_rw, self.nd_perm, b_nd, b_win):
            r2.addWidget(w)
        cl.addLayout(r1)
        cl.addLayout(r2)
        lay.addWidget(card)
        self.sec_msg = QLabel("พร้อมตรวจสอบ")
        self.sec_msg.setObjectName("StatusBanner")
        lay.addWidget(self.sec_msg)
        self.sec_table = ResultsTableWidget("ผลการตรวจสอบ")
        lay.addWidget(self.sec_table, 1)

        b_vuln.clicked.connect(lambda: self._submit(run_vuln_scan_task, lambda r: (self.sec_table.set_rows(r.get("findings") or []), self.sec_msg.setText(f"✅ พบ {r.get('count', 0)} รายการ")), lambda e: self.sec_msg.setText(f"❌ {e}"), self.vuln_target.text().strip()))
        b_qf.clicked.connect(lambda: self._submit(run_quick_full_scan_task, lambda r: (self.sec_table.set_rows((r.get("vuln") or {}).get("findings") or []), self.sec_msg.setText(f"✅ Port: {(r.get('port') or {}).get('count', 0)} · Vuln: {(r.get('vuln') or {}).get('count', 0)}")), lambda e: self.sec_msg.setText(f"❌ {e}"), self.vuln_target.text().strip()))
        b_nd.clicked.connect(lambda: self._submit(run_net_device_audit_task, lambda r: (self.sec_table.set_rows(r.get("findings") or []), self.sec_msg.setText(f"✅ Network Device Audit ({r.get('mode')}): {r.get('count', 0)} รายการ")), lambda e: self.sec_msg.setText(f"❌ {e}"), self.vuln_target.text().strip(), self.nd_mode.currentText(), 161, self.nd_rw.isChecked(), self.nd_perm.isChecked()))
        b_win.clicked.connect(lambda: self._submit(run_windows_audit_task, lambda r: (self.sec_table.set_rows(r.get("checks") or []), self.sec_msg.setText(r.get("summary") or f"✅ ตรวจสอบ Windows {len(r.get('checks') or [])} หัวข้อ")), lambda e: self.sec_msg.setText(f"❌ {e}")))
        return page

    def _build_lookup_tab(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        t = QLabel("🔎 IP / MAC / OUI / VLSM & Threat Intelligence Lookup")
        t.setObjectName("PageTitle")
        lay.addWidget(t)

        card = QFrame()
        card.setObjectName("Card")
        c_lay = QVBoxLayout(card)
        c_lay.setSpacing(8)
        r1 = QHBoxLayout()
        self.lk_query = QLineEdit()
        self.lk_query.setPlaceholderText("8.8.8.8 / 192.168.10.0/26 / BC:24:11:01:02:03 / ubiquiti")
        self.lk_mask = QLineEdit()
        self.lk_mask.setPlaceholderText("Subnet Mask (optional)")
        self.lk_mask.setMaximumWidth(180)
        self.lk_vlsm = QSpinBox()
        self.lk_vlsm.setRange(0, 64)
        self.lk_vlsm.setPrefix("VLSM: ")
        btn = QPushButton("🔍 ค้นหา")
        btn.setObjectName("PrimaryBtn")
        for w in (self.lk_query, self.lk_mask, self.lk_vlsm, btn):
            r1.addWidget(w)

        r2 = QHBoxLayout()
        self.lk_ptr = QCheckBox("Reverse PTR")
        self.lk_online = QCheckBox("🌐 เช็คละเอียด Online (IPinfo + VirusTotal)")
        btn_keys = QPushButton("🔑 API Keys")
        btn_ipinfo = QPushButton("⬇️ อัปเดต IPinfo DB")
        btn_oui = QPushButton("⬇️ อัปเดต IEEE OUI")
        r2.addWidget(self.lk_ptr)
        r2.addWidget(self.lk_online)
        r2.addStretch()
        r2.addWidget(btn_keys)
        r2.addWidget(btn_ipinfo)
        r2.addWidget(btn_oui)
        c_lay.addLayout(r1)
        c_lay.addLayout(r2)
        lay.addWidget(card)

        self.lk_msg = QLabel("พร้อมค้นหา — รองรับฐานข้อมูล OUI, IPinfo (4 CSV + Live) และ VirusTotal v3")
        self.lk_msg.setObjectName("StatusBanner")
        lay.addWidget(self.lk_msg)

        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(10)
        self._lk_cards: list[tuple[QLabel, QLabel, QLabel]] = []
        for default_lbl in ("IP / QUERY", "LOCATION / NETWORK", "ASN / ORGANIZATION", "THREAT VERDICT"):
            sc = QFrame()
            sc.setObjectName("SubCard")
            sl = QVBoxLayout(sc)
            sl.setContentsMargins(12, 10, 12, 10)
            lbl_t = QLabel(default_lbl)
            lbl_t.setObjectName("StatLabel")
            lbl_v = QLabel("-")
            lbl_v.setObjectName("StatValue")
            lbl_s = QLabel("-")
            lbl_s.setObjectName("StatSub")
            sl.addWidget(lbl_t)
            sl.addWidget(lbl_v)
            sl.addWidget(lbl_s)
            kpi_row.addWidget(sc, 1)
            self._lk_cards.append((lbl_t, lbl_v, lbl_s))
        lay.addLayout(kpi_row)

        self.lk_table = ResultsTableWidget("สรุปรายละเอียด (Grouped Summary)")
        self.lk_intel_table = ResultsTableWidget("Threat & Privacy Intelligence (VirusTotal / IPinfo)")
        self.vlsm_table = ResultsTableWidget("VLSM Child Subnets")
        tabs = QTabWidget()
        tabs.addTab(self.lk_table, "Summary && Details")
        tabs.addTab(self.lk_intel_table, "Threat && Privacy (VT / IPinfo)")
        tabs.addTab(self.vlsm_table, "VLSM Subnets")
        lay.addWidget(tabs, 1)

        btn.clicked.connect(self._run_lookup)
        self.lk_query.returnPressed.connect(self._run_lookup)
        btn_keys.clicked.connect(self._open_api_keys_dialog)
        btn_ipinfo.clicked.connect(lambda: self._submit(update_ipinfo_db_task, lambda r: self.lk_msg.setText(f"✅ อัปเดต IPinfo DB สำเร็จ {r['total_rows']:,} แถว (4 ไฟล์)"), lambda e: self.lk_msg.setText(f"❌ {e}")))
        btn_oui.clicked.connect(lambda: self._submit(mac_ip_db.update_oui_cache, lambda r: self.lk_msg.setText(f"✅ อัปเดตสำเร็จ {r[0]:,} OUIs"), lambda e: self.lk_msg.setText(f"❌ {e}")))
        return page

    def _run_lookup(self) -> None:
        query = self.lk_query.text().strip()
        if not query:
            self.lk_msg.setText("❌ กรุณาระบุ IP, CIDR, MAC/OUI หรือชื่อ Vendor")
            return
        online = self.lk_online.isChecked()
        self.lk_msg.setText("⏳ กำลังค้นหา" + (" (รวม IPinfo + VirusTotal)..." if online else "..."))
        self._submit(
            perform_lookup,
            self._on_lookup_done,
            lambda e: self.lk_msg.setText(f"❌ {e}"),
            query,
            self.lk_mask.text(),
            self.lk_vlsm.value(),
            self.lk_ptr.isChecked(),
            online,
        )

    def _on_lookup_done(self, res: dict[str, Any]) -> None:
        if not res.get("ok"):
            self.lk_msg.setText(f"❌ {res.get('error', 'ไม่พบข้อมูล')}")
            return
        display = res.get("display") or {}
        cards = display.get("cards") or []
        for idx, (lbl_t, lbl_v, lbl_s) in enumerate(self._lk_cards):
            if idx < len(cards):
                lbl_t.setText(str(cards[idx].get("label", "-")))
                lbl_v.setText(str(cards[idx].get("value", "-")))
                lbl_s.setText(str(cards[idx].get("sub", "-")))
        detail_rows = display.get("detail_rows") or []
        intel_rows = display.get("intel_rows") or []
        self.lk_table.set_rows(detail_rows, columns=["category", "field", "value"])
        self.lk_intel_table.set_rows(intel_rows, columns=["source", "field", "value", "status"])
        self.vlsm_table.set_rows((res.get("data") or {}).get("vlsm_subnets") or [])
        extra = " · Online Intel" if self.lk_online.isChecked() and res.get("type") == "ip" else ""
        self.lk_msg.setText(f"✅ ประเภท: {res['type'].upper()}{extra} ({len(detail_rows)} รายการ)")

    def _open_api_keys_dialog(self) -> bool:
        st = get_api_key_status_task()
        dlg = QDialog(self)
        dlg.setWindowTitle("API Keys (Local Only — Gitignored)")
        dlg.setMinimumWidth(460)
        form = QFormLayout(dlg)
        info_lbl = QLabel(f"เก็บเฉพาะในเครื่อง: {st['keys_file']}\n(ไม่ถูกบันทึกขึ้น Git หรือ bundled ในแอป)")
        info_lbl.setObjectName("MutedText")
        info_lbl.setWordWrap(True)
        form.addRow(info_lbl)
        ipinfo_edit = QLineEdit()
        ipinfo_edit.setEchoMode(QLineEdit.EchoMode.Password)
        ipinfo_edit.setPlaceholderText(st["ipinfo_masked"] or "ยังไม่ได้ตั้งค่า IPinfo token")
        vt_edit = QLineEdit()
        vt_edit.setEchoMode(QLineEdit.EchoMode.Password)
        vt_edit.setPlaceholderText(st["virustotal_masked"] or "ยังไม่ได้ตั้งค่า VirusTotal API key")
        form.addRow("IPinfo Token", ipinfo_edit)
        form.addRow("VirusTotal API Key", vt_edit)
        btns = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        btns.accepted.connect(dlg.accept)
        btns.rejected.connect(dlg.reject)
        form.addRow(btns)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return False
        save_api_keys_task(
            ipinfo_token=ipinfo_edit.text().strip() or None,
            virustotal_api_key=vt_edit.text().strip() or None,
        )
        self.lk_msg.setText("✅ บันทึก API Keys ภายในเครื่องเรียบร้อยแล้ว")
        return True

    def _build_services_tab(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        t = QLabel("🔌 Embedded Services & Terminal Launchers")
        t.setObjectName("PageTitle")
        lay.addWidget(t)

        tabs = QTabWidget()
        self.scp_console = ConsolePanelWidget("SCP/SFTP Server (siraspaces)", os.path.join("extras", "siraspaces", "scp_server.py"), "--port 2222")
        self.mon_console = ConsolePanelWidget("Continuous Network Monitor", "monitor.py", "-n 192.168.1.0/24 -i 30")
        tabs.addTab(self.scp_console, "📦 SCP/SFTP Console")
        tabs.addTab(self.mon_console, "🔭 Monitor Console")

        term_page = QWidget()
        tl = QGridLayout(term_page)
        self.term_msg = QLabel("งานที่ต้องใช้สิทธิ์ sudo หรือ interactive SSH จะเปิดใน Terminal ของ OS")
        self.term_msg.setObjectName("MutedText")
        tl.addWidget(self.term_msg, 0, 0, 1, 2)
        for idx, (key, (_rel, is_sudo, title)) in enumerate(TERMINAL_TOOLS.items()):
            card = QFrame()
            card.setObjectName("Card")
            cl = QVBoxLayout(card)
            cl.addWidget(QLabel(f"<b>{title}</b>"))
            btn = QPushButton("เปิดใน Terminal" + (" (sudo)" if is_sudo else ""))
            btn.clicked.connect(lambda _checked=False, k=key: self._open_term(k))
            cl.addWidget(btn)
            tl.addWidget(card, 1 + idx // 2, idx % 2)
        tabs.addTab(term_page, "💻 OS Terminal Tools")
        lay.addWidget(tabs, 1)
        return page

    def _open_term(self, tool_key: str) -> None:
        res = open_in_terminal(tool_key)
        self.term_msg.setText(f"✅ เปิด {res['title']}" if res.get("ok") else f"❌ {res.get('error', 'Failed')}")

    def _reposition_startup_overlay(self) -> None:
        cw = self.centralWidget()
        if cw is None or not hasattr(self, "startup_overlay"):
            return
        margin = 24
        x = max(margin, cw.width() - self.startup_overlay.width() - margin)
        y = max(margin, cw.height() - self.startup_overlay.height() - margin)
        self.startup_overlay.move(x, y)

    def dismiss_startup_overlay(self, immediate: bool = True) -> None:
        """ปิด Startup Infinity Overlay ทันทีหรือแบบค่อยๆ จางหาย"""
        if hasattr(self, "startup_overlay"):
            self.startup_overlay.dismiss(immediate=immediate)

    def showEvent(self, event: QShowEvent) -> None:  # noqa: N802
        super().showEvent(event)
        if not self._startup_overlay_shown:
            self._startup_overlay_shown = True
            self._reposition_startup_overlay()
            self.startup_overlay.start()

    def resizeEvent(self, event: QResizeEvent) -> None:  # noqa: N802
        super().resizeEvent(event)
        self._reposition_startup_overlay()

    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802
        self.dismiss_startup_overlay(immediate=True)
        save_ui_settings(theme=self._theme_mode, geometry=self.saveGeometry())
        if not self._force_quit and self.tray_icon.isVisible():
            event.ignore()
            self.hide()
            return
        self.scp_console.stop_service()
        self.mon_console.stop_service()
        self.tray_icon.hide()
        self.pool.waitForDone(3000)
        super().closeEvent(event)

    def quit_application(self) -> None:
        """หยุดบริการพื้นหลังทั้งหมดและปิดแอพอย่างสมบูรณ์"""
        self._force_quit = True
        self.dismiss_startup_overlay(immediate=True)
        self.scp_console.stop_service()
        self.mon_console.stop_service()
        self.tray_icon.hide()
        save_ui_settings(theme=self._theme_mode, geometry=self.saveGeometry())
        self.pool.waitForDone(3000)
        self.close()
        self.app.quit()


def run_desktop_app(theme: str | None = None, argv: list[str] | None = None) -> int:
    """เปิดหน้าต่าง NE_Scan Standalone Native Desktop App (PySide6 / Qt 6)"""
    app = QApplication.instance()
    created = False
    if app is None:
        app = QApplication(list(argv) if argv is not None else [])
        created = True
    app.setApplicationName(ne_version.display_app_name())
    app.setOrganizationName("themoon-789")
    app.setWindowIcon(create_infinity_icon(128))
    app.setQuitOnLastWindowClosed(False)
    win = NEScanMainWindow(app, initial_theme=theme)
    win.show()
    if created:
        return int(app.exec())
    return 0
