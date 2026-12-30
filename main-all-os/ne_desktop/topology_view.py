#!/usr/bin/env python3
"""
NE_Scan Desktop — Native Interactive Topology View (`QGraphicsView`)
====================================================================
แผนผังเครือข่าย Native แท้ รองรับ Tree / Radial / Cluster, ซูม/แพน/ลากโหนด,
การ์ดโหนด 3 บรรทัด (IP / MAC / Vendor), Device Inspector, ตาราง MAC→Vendor,
SNMP Switch Port/VLAN Enrichment และ Export PNG / SVG / JSON / Mermaid (Theme-Aware 2027)
"""

from __future__ import annotations

import math
import os
from typing import Any, Callable

from PySide6.QtCore import QPointF, QRectF, QSize, Qt, QThreadPool
from PySide6.QtGui import QBrush, QColor, QFont, QImage, QPainter, QPainterPath, QPen
from PySide6.QtSvg import QSvgGenerator
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGraphicsItem,
    QGraphicsPathItem,
    QGraphicsRectItem,
    QGraphicsScene,
    QGraphicsView,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QSplitter,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

import ne_paths
from ne_desktop.theme import (
    get_current_theme,
    get_node_colors,
    get_theme_tokens,
    mono_font,
    ui_font,
)
from ne_desktop.widgets import ResultsTableWidget
from ne_desktop.workers import (
    FunctionWorker,
    resolve_map_macs_task,
    run_map_task,
    save_topology_outputs,
)

NODE_W = 224.0
NODE_H = 78.0

ROLE_COLORS: dict[str, str] = get_node_colors("dark")


def _pick_node_color(node: dict[str, Any], theme_name: str | None = None) -> str:
    colors = get_node_colors(theme_name)
    role = f"{node.get('role', '')} {node.get('device_type', '')} {node.get('role_label', '')}".lower()
    for key, color in colors.items():
        if key != "default" and key in role:
            return color
    return colors["default"]


def compute_layout_positions(nodes: list[dict[str, Any]], mode: str = "tree") -> dict[str, QPointF]:
    """คำนวณพิกัด (x, y) ของโหนดในแผนผังตามรูปแบบ Tree / Radial / Cluster"""
    positions: dict[str, QPointF] = {}
    if not nodes:
        return positions

    eff_mode = (mode or "tree").lower()
    if eff_mode == "radial":
        center = nodes[0]
        positions[str(center.get("id", center.get("ip", "0")))] = QPointF(0.0, 0.0)
        rest = nodes[1:]
        radius = max(230.0, len(rest) * 34.0)
        for idx, n in enumerate(rest):
            ang = (2.0 * math.pi * idx) / max(1, len(rest))
            nid = str(n.get("id", n.get("ip", idx)))
            positions[nid] = QPointF(radius * math.cos(ang), radius * math.sin(ang))
        return positions

    if eff_mode == "cluster":
        groups: dict[str, list[dict[str, Any]]] = {}
        for n in nodes:
            key = str(n.get("role_label") or n.get("device_type") or n.get("role") or "Device")
            groups.setdefault(key, []).append(n)
        col_x = 0.0
        for g_nodes in groups.values():
            for row_idx, n in enumerate(g_nodes):
                nid = str(n.get("id", n.get("ip", f"{col_x}_{row_idx}")))
                positions[nid] = QPointF(col_x, row_idx * (NODE_H + 30.0))
            col_x += NODE_W + 64.0
        return positions

    # Tree layout: virtual/gateway on top, others evenly across lower rows
    top_nodes = [
        n
        for n in nodes
        if n.get("is_virtual")
        or "gateway" in str(n.get("role", "")).lower()
        or "router" in str(n.get("role", "")).lower()
    ]
    if not top_nodes:
        top_nodes = [nodes[0]]
    top_ids = {str(n.get("id", n.get("ip", i))) for i, n in enumerate(top_nodes)}
    rest = [n for i, n in enumerate(nodes) if str(n.get("id", n.get("ip", i))) not in top_ids]

    top_w = len(top_nodes) * (NODE_W + 40.0) - 40.0
    for idx, n in enumerate(top_nodes):
        nid = str(n.get("id", n.get("ip", idx)))
        positions[nid] = QPointF(-top_w / 2.0 + idx * (NODE_W + 40.0) + NODE_W / 2.0, idx * 110.0)

    per_row = max(2, min(5, math.ceil(math.sqrt(max(1, len(rest))))))
    base_y = len(top_nodes) * 110.0 + 70.0
    for idx, n in enumerate(rest):
        row = idx // per_row
        col = idx % per_row
        row_count = min(per_row, len(rest) - row * per_row)
        row_w = row_count * (NODE_W + 34.0) - 34.0
        nid = str(n.get("id", n.get("ip", f"r{idx}")))
        positions[nid] = QPointF(-row_w / 2.0 + col * (NODE_W + 34.0) + NODE_W / 2.0, base_y + row * (NODE_H + 46.0))
    return positions


class TopologyNodeItem(QGraphicsRectItem):
    """การ์ดโหนด 3 บรรทัด (IP / MAC / Vendor) ที่ลากย้ายและคลิกเลือกดู Inspector ได้ (Theme-Aware)"""

    def __init__(
        self,
        node_data: dict[str, Any],
        on_select: Callable[[dict[str, Any]], None],
        theme_name: str | None = None,
    ) -> None:
        super().__init__(QRectF(0, 0, NODE_W, NODE_H))
        self.node_data = node_data
        self._on_select = on_select
        self._theme_name = theme_name
        self._accent = QColor(_pick_node_color(node_data, theme_name))
        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIsMovable, True)
        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIsSelectable, True)
        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemSendsGeometryChanges, True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def set_theme(self, theme_name: str) -> None:
        """อัปเดตธีมของการ์ดโหนดและสั่งวาดใหม่"""
        self._theme_name = theme_name
        self._accent = QColor(_pick_node_color(self.node_data, theme_name))
        self.update()

    def paint(self, painter: QPainter, option: Any, widget: Any = None) -> None:  # noqa: N802
        eff_theme = self._theme_name or get_current_theme()
        tokens = get_theme_tokens(eff_theme)
        self._accent = QColor(_pick_node_color(self.node_data, eff_theme))

        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        rect = self.rect()
        bg = QColor(tokens["node_bg"])
        if self.isSelected():
            border = self._accent
        else:
            border = QColor(tokens["node_border"])
        painter.setBrush(QBrush(bg))
        painter.setPen(QPen(border, 2.4 if self.isSelected() else 1.4))
        painter.drawRoundedRect(rect, 11, 11)

        painter.setBrush(QBrush(self._accent))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.drawRoundedRect(QRectF(0, 12, 5, NODE_H - 24), 2.5, 2.5)

        ip_txt = str(self.node_data.get("ip") or self.node_data.get("label") or "-")
        mac_txt = str(self.node_data.get("mac") or "N/A")
        vend_txt = str(self.node_data.get("vendor") or self.node_data.get("role_label") or "-")
        if self.node_data.get("rtt_ms") is not None:
            vend_txt = f"{vend_txt} · {self.node_data['rtt_ms']}ms"

        painter.setPen(QColor(tokens["text"]))
        painter.setFont(mono_font(11, QFont.Weight.Bold))
        painter.drawText(QRectF(14, 10, NODE_W - 24, 20), Qt.AlignmentFlag.AlignLeft, ip_txt)

        painter.setPen(QColor(tokens["accent_fg"]))
        painter.setFont(mono_font(9, QFont.Weight.Medium))
        painter.drawText(QRectF(14, 32, NODE_W - 24, 16), Qt.AlignmentFlag.AlignLeft, mac_txt)

        painter.setPen(QColor(tokens["muted"]))
        painter.setFont(ui_font(9))
        painter.drawText(QRectF(14, 51, NODE_W - 24, 18), Qt.AlignmentFlag.AlignLeft, vend_txt)

    def mousePressEvent(self, event: Any) -> None:  # noqa: N802
        super().mousePressEvent(event)
        self._on_select(self.node_data)


class TopologyGraphicsView(QGraphicsView):
    """Canvas แผนผัง Native พร้อมซูมด้วย Scroll, แพนด้วยการลาก และ Export PNG / SVG (Theme-Aware)"""

    def __init__(self, parent: QWidget | None = None) -> None:
        self._theme_name = get_current_theme()
        tokens = get_theme_tokens(self._theme_name)
        self._scene = QGraphicsScene(parent)
        self._scene.setBackgroundBrush(QBrush(QColor(tokens["canvas_bg"])))
        self._edges: list[QGraphicsPathItem] = []
        super().__init__(self._scene, parent)
        self.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        self.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)
        self.setTransformationAnchor(QGraphicsView.ViewportAnchor.AnchorUnderMouse)
        self.setMinimumSize(460, 340)

    def apply_theme(self, theme_name: str | None = None) -> None:
        """ปรับสีพื้นหลัง Scene, เส้นเชื่อม และโหนดทั้งหมดให้เข้ากับธีม"""
        eff = theme_name or get_current_theme()
        self._theme_name = eff
        tokens = get_theme_tokens(eff)
        self._scene.setBackgroundBrush(QBrush(QColor(tokens["canvas_bg"])))
        edge_pen = QPen(QColor(tokens["accent"]), 1.8)
        for edge in self._edges:
            edge.setPen(edge_pen)
        for item in self._scene.items():
            if isinstance(item, TopologyNodeItem):
                item.set_theme(eff)
        self._scene.update()
        self.viewport().update()

    def render_topology(
        self,
        topo: dict[str, Any] | None,
        layout_mode: str = "tree",
        filter_text: str = "",
        on_select: Callable[[dict[str, Any]], None] | None = None,
    ) -> int:
        """วาดโหนดและเส้นเชื่อมจาก topology dict ลง QGraphicsScene"""
        self._scene.clear()
        self._edges.clear()
        if not topo or not isinstance(topo, dict):
            return 0
        q = str(filter_text or "").strip().lower()
        nodes = [n for n in topo.get("nodes", []) if isinstance(n, dict)]
        if q:
            nodes = [
                n
                for n in nodes
                if q
                in f"{n.get('ip','')} {n.get('mac','')} {n.get('vendor','')} {n.get('hostname','')} {n.get('role_label','')}".lower()
            ]
        if not nodes:
            return 0

        pos_map = compute_layout_positions(nodes, mode=layout_mode)
        item_map: dict[str, TopologyNodeItem] = {}
        cb = on_select or (lambda _d: None)
        eff_theme = get_current_theme()

        for idx, n in enumerate(nodes):
            nid = str(n.get("id", n.get("ip", idx)))
            pt = pos_map.get(nid, QPointF(0, 0))
            item = TopologyNodeItem(n, cb, theme_name=eff_theme)
            item.setPos(pt.x() - NODE_W / 2.0, pt.y() - NODE_H / 2.0)
            self._scene.addItem(item)
            item_map[nid] = item

        edges = topo.get("edges") or topo.get("links") or []
        if edges:
            for e in edges:
                src = str(e.get("source", e.get("from", "")))
                dst = str(e.get("target", e.get("to", "")))
                if src in item_map and dst in item_map:
                    self._add_edge(item_map[src], item_map[dst])
        elif len(nodes) > 1:
            root_id = str(nodes[0].get("id", nodes[0].get("ip", 0)))
            if root_id in item_map:
                for n in nodes[1:]:
                    nid = str(n.get("id", n.get("ip", "")))
                    if nid in item_map:
                        self._add_edge(item_map[root_id], item_map[nid])

        self._scene.setSceneRect(self._scene.itemsBoundingRect().adjusted(-60, -60, 60, 60))
        self.fit_all()
        return len(item_map)

    def _add_edge(self, src: TopologyNodeItem, dst: TopologyNodeItem) -> None:
        tokens = get_theme_tokens(get_current_theme())
        p1 = src.pos() + QPointF(NODE_W / 2.0, NODE_H)
        p2 = dst.pos() + QPointF(NODE_W / 2.0, 0.0)
        mid_y = (p1.y() + p2.y()) / 2.0
        path = QPainterPath(p1)
        path.cubicTo(QPointF(p1.x(), mid_y), QPointF(p2.x(), mid_y), p2)
        line = QGraphicsPathItem(path)
        line.setPen(QPen(QColor(tokens["accent"]), 1.8))
        line.setZValue(-1)
        self._scene.addItem(line)
        self._edges.append(line)

    def fit_all(self) -> None:
        rect = self._scene.itemsBoundingRect()
        if not rect.isEmpty():
            self.fitInView(rect.adjusted(-40, -40, 40, 40), Qt.AspectRatioMode.KeepAspectRatio)

    def reset_zoom(self) -> None:
        self.resetTransform()

    def wheelEvent(self, event: Any) -> None:  # noqa: N802
        factor = 1.15 if event.angleDelta().y() > 0 else 1.0 / 1.15
        self.scale(factor, factor)

    def export_png(self, out_path: str) -> str:
        """บันทึกแผนผังเป็นไฟล์ PNG (พื้นหลังตามธีมปัจจุบัน และรองรับ read-only CWD)"""
        resolved = ne_paths.out_path(out_path)
        parent = os.path.dirname(resolved)
        if parent:
            os.makedirs(parent, exist_ok=True)
        tokens = get_theme_tokens(get_current_theme())
        rect = self._scene.itemsBoundingRect().adjusted(-40, -40, 40, 40)
        w = max(400, int(rect.width()))
        h = max(300, int(rect.height()))
        img = QImage(w, h, QImage.Format.Format_ARGB32)
        img.fill(QColor(tokens["canvas_bg"]))
        painter = QPainter(img)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        self._scene.render(painter, QRectF(0, 0, w, h), rect)
        painter.end()
        img.save(resolved, "PNG")
        return resolved

    def export_svg(self, out_path: str) -> str:
        """บันทึกแผนผังเป็นไฟล์ SVG (รองรับ read-only CWD)"""
        resolved = ne_paths.out_path(out_path)
        parent = os.path.dirname(resolved)
        if parent:
            os.makedirs(parent, exist_ok=True)
        rect = self._scene.itemsBoundingRect().adjusted(-40, -40, 40, 40)
        w = max(400, int(rect.width()))
        h = max(300, int(rect.height()))
        gen = QSvgGenerator()
        gen.setFileName(resolved)
        gen.setSize(QSize(w, h))
        gen.setViewBox(QRectF(0, 0, w, h))
        painter = QPainter(gen)
        self._scene.render(painter, QRectF(0, 0, w, h), rect)
        painter.end()
        return resolved


class TopologyTabWidget(QWidget):
    """แท็บแผนผังเครือข่าย Native พร้อม Inspector, ตาราง MAC→Vendor, SNMP Enrichment และ Export"""

    def __init__(self, thread_pool: QThreadPool, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.pool = thread_pool
        self._current_topo: dict[str, Any] | None = None
        self._active_workers: list[FunctionWorker] = []

        lay = QVBoxLayout(self)
        lay.setSpacing(10)

        title = QLabel("🗺️ Network Topology Mapper (Native QGraphicsView)")
        title.setObjectName("PageTitle")
        lay.addWidget(title)

        card = QFrame()
        card.setObjectName("Card")
        c_lay = QVBoxLayout(card)
        c_lay.setContentsMargins(14, 12, 14, 12)
        c_lay.setSpacing(8)

        row1 = QHBoxLayout()
        self.target_input = QLineEdit()
        self.target_input.setPlaceholderText("Subnet เช่น 192.168.1.0/24")
        self.name_input = QLineEdit()
        self.name_input.setPlaceholderText("ชื่อเครือข่าย (เช่น Office-LAN)")
        self.scan_btn = QPushButton("🔍 สแกนและสร้างแผนผัง")
        self.scan_btn.setObjectName("PrimaryBtn")
        self.import_btn = QPushButton("📂 นำเข้า CSV/JSON")
        row1.addWidget(self.target_input)
        row1.addWidget(self.name_input)
        row1.addWidget(self.scan_btn)
        row1.addWidget(self.import_btn)
        c_lay.addLayout(row1)

        row2 = QHBoxLayout()
        row2.setSpacing(10)
        self.switch_ip_input = QLineEdit()
        self.switch_ip_input.setPlaceholderText("Switch IP (SNMP Port/VLAN)")
        self.router_ip_input = QLineEdit()
        self.router_ip_input.setPlaceholderText("Router IP (SNMP Subnets)")
        self.comm_input = QLineEdit("public")
        self.comm_input.setMaximumWidth(120)
        self.auto_save_chk = QCheckBox("Auto-save")
        self.auto_save_chk.setChecked(True)
        self.online_oui_chk = QCheckBox("Online OUI")
        row2.addWidget(self.switch_ip_input, 1)
        row2.addWidget(self.router_ip_input, 1)
        row2.addWidget(self.comm_input)
        row2.addWidget(self.auto_save_chk)
        row2.addWidget(self.online_oui_chk)
        c_lay.addLayout(row2)

        row3 = QHBoxLayout()
        self.layout_combo = QComboBox()
        self.layout_combo.addItems(["Tree", "Radial", "Cluster"])
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("ค้นหา IP / MAC / Vendor...")
        self.fit_btn = QPushButton("Fit")
        self.reset_btn = QPushButton("Reset")
        self.save_all_btn = QPushButton("💾 Save All")
        self.resolve_btn = QPushButton("🔎 Resolve MACs")
        self.export_png_btn = QPushButton("PNG")
        self.export_svg_btn = QPushButton("SVG")
        for w in (
            self.layout_combo,
            self.search_input,
            self.fit_btn,
            self.reset_btn,
            self.save_all_btn,
            self.resolve_btn,
            self.export_png_btn,
            self.export_svg_btn,
        ):
            row3.addWidget(w)
        c_lay.addLayout(row3)

        self.status_lbl = QLabel("พร้อมใช้งาน — สแกนสดหรือนำเข้าไฟล์ CSV/JSON")
        self.status_lbl.setObjectName("StatusBanner")
        c_lay.addWidget(self.status_lbl)
        lay.addWidget(card)

        self.sub_tabs = QTabWidget()
        splitter = QSplitter(Qt.Orientation.Horizontal)
        self.view = TopologyGraphicsView()
        splitter.addWidget(self.view)

        insp_frame = QFrame()
        insp_frame.setObjectName("SubCard")
        insp_frame.setMinimumWidth(260)
        insp_lay = QVBoxLayout(insp_frame)
        insp_lay.setContentsMargins(12, 12, 12, 12)
        insp_title = QLabel("รายละเอียดอุปกรณ์ (Inspector)")
        insp_title.setStyleSheet("font-weight: 700;")
        insp_lay.addWidget(insp_title)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        form_wrap = QWidget()
        form_wrap.setObjectName("TransparentWrap")
        self.inspector_form = QFormLayout(form_wrap)
        self._insp_labels: dict[str, QLabel] = {}
        for key in ("IP", "MAC", "OUI / Type", "Vendor", "Hostname", "OS", "Latency", "Ports", "Switch Port", "VLAN", "Port Speed"):
            lbl = QLabel("-")
            lbl.setWordWrap(True)
            self._insp_labels[key] = lbl
            self.inspector_form.addRow(key, lbl)
        scroll.setWidget(form_wrap)
        insp_lay.addWidget(scroll)
        splitter.addWidget(insp_frame)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 1)

        self.sub_tabs.addTab(splitter, "Interactive Canvas")
        self.devices_table = ResultsTableWidget("ตาราง MAC → Vendor & Device Type")
        self.sub_tabs.addTab(self.devices_table, "MAC → Vendor Table")
        lay.addWidget(self.sub_tabs, 1)

        self.scan_btn.clicked.connect(self.start_live_scan)
        self.import_btn.clicked.connect(self.choose_import_file)
        self.layout_combo.currentTextChanged.connect(self.redraw_canvas)
        self.search_input.textChanged.connect(self.redraw_canvas)
        self.fit_btn.clicked.connect(self.view.fit_all)
        self.reset_btn.clicked.connect(self.view.reset_zoom)
        self.save_all_btn.clicked.connect(self.save_current_map)
        self.resolve_btn.clicked.connect(self.resolve_current_macs)
        self.export_png_btn.clicked.connect(self.export_png_dialog)
        self.export_svg_btn.clicked.connect(self.export_svg_dialog)

    def apply_theme(self, theme_name: str | None = None) -> None:
        """อัปเดตธีมให้ Canvas แผนผังและตาราง MAC→Vendor ทันที"""
        self.view.apply_theme(theme_name)
        self.devices_table.refresh_theme(theme_name)

    def _submit(self, fn: Callable[..., Any], on_done: Callable[[Any], None], *args: Any, **kwargs: Any) -> None:
        worker = FunctionWorker(fn, *args, **kwargs)
        self._active_workers.append(worker)

        def _done(res: Any) -> None:
            if worker in self._active_workers:
                self._active_workers.remove(worker)
            on_done(res)

        def _err(msg: str) -> None:
            if worker in self._active_workers:
                self._active_workers.remove(worker)
            self.status_lbl.setText(f"❌ {msg}")

        worker.signals.finished.connect(_done)
        worker.signals.error.connect(_err)
        self.pool.start(worker)

    def start_live_scan(self) -> None:
        """เริ่มสแกนและสร้างแผนผังแบบ background"""
        target = self.target_input.text().strip()
        if not target:
            self.status_lbl.setText("❌ กรุณาระบุ Subnet เป้าหมาย")
            return
        self.status_lbl.setText(f"⏳ กำลังสแกนและสร้างแผนผัง {target}...")
        self._submit(
            run_map_task,
            self._on_map_ready,
            target=target,
            network_name=self.name_input.text().strip(),
            auto_save=self.auto_save_chk.isChecked(),
            online_oui=self.online_oui_chk.isChecked(),
            switch_ip=self.switch_ip_input.text().strip(),
            router_ip=self.router_ip_input.text().strip(),
            snmp_community=self.comm_input.text().strip() or "public",
        )

    def choose_import_file(self, file_path: str | None = None) -> None:
        """นำเข้าไฟล์ CSV/JSON ใน data/ หรือ output/"""
        selected = file_path
        if not selected:
            os.makedirs(ne_paths.DATA_DIR, exist_ok=True)
            selected, _ = QFileDialog.getOpenFileName(
                self, "เลือกไฟล์ CSV/JSON", ne_paths.DATA_DIR, "Scan Files (*.csv *.json)"
            )
        if not selected:
            return
        self.status_lbl.setText("⏳ กำลังโหลดแผนผังจากไฟล์...")
        self._submit(
            run_map_task,
            self._on_map_ready,
            input_file=selected,
            network_name=self.name_input.text().strip(),
            auto_save=self.auto_save_chk.isChecked(),
            online_oui=self.online_oui_chk.isChecked(),
            switch_ip=self.switch_ip_input.text().strip(),
            router_ip=self.router_ip_input.text().strip(),
            snmp_community=self.comm_input.text().strip() or "public",
        )

    def _on_map_ready(self, res: dict[str, Any]) -> None:
        self._current_topo = res.get("topo")
        devices = res.get("devices") or []
        self.devices_table.set_rows(
            devices,
            columns=["ip", "mac", "mac_oui", "vendor", "device_type", "hostname", "os", "switch_port", "vlan"],
        )
        self.redraw_canvas()
        extra = f" · บันทึกที่ {res['html_file']}" if res.get("html_file") else ""
        self.status_lbl.setText(f"✅ แผนผังพร้อมแล้ว ({res.get('node_count', 0)} nodes){extra}")

    def redraw_canvas(self) -> None:
        """วาดแผนผังใหม่เมื่อเปลี่ยน Layout หรือข้อความค้นหา"""
        self.view.render_topology(
            self._current_topo,
            layout_mode=self.layout_combo.currentText().lower(),
            filter_text=self.search_input.text(),
            on_select=self.show_inspector,
        )

    def show_inspector(self, node: dict[str, Any]) -> None:
        """แสดงรายละเอียดโหนดที่คลิกใน Inspector panel"""
        ports = ", ".join(f"{p.get('port')}/{p.get('service')}" for p in node.get("open_ports", [])) or "-"
        self._insp_labels["IP"].setText(str(node.get("ip", "-")))
        self._insp_labels["MAC"].setText(str(node.get("mac", "N/A")))
        self._insp_labels["OUI / Type"].setText(str(node.get("mac_type", "-")))
        self._insp_labels["Vendor"].setText(str(node.get("vendor", "Unknown")))
        self._insp_labels["Hostname"].setText(str(node.get("hostname", "N/A")))
        self._insp_labels["OS"].setText(str(node.get("os", "Unknown")))
        self._insp_labels["Latency"].setText(f"{node['rtt_ms']} ms" if node.get("rtt_ms") is not None else "-")
        self._insp_labels["Ports"].setText(ports)
        self._insp_labels["Switch Port"].setText(str(node.get("if_name") or node.get("switch_port") or "-"))
        self._insp_labels["VLAN"].setText(str(node.get("vlan") or "-"))
        self._insp_labels["Port Speed"].setText(str(node.get("port_speed") or "-"))

    def save_current_map(self) -> None:
        """บันทึก Topology ปัจจุบันลง output/ (HTML, JSON, Mermaid)"""
        if not self._current_topo:
            self.status_lbl.setText("⚠️ ยังไม่มีแผนผังให้บันทึก")
            return
        saved = save_topology_outputs(self._current_topo, network_name=self.name_input.text().strip())
        self.status_lbl.setText(f"✅ บันทึกแล้ว: {saved['json_file']} / {saved['mermaid_file']}")

    def resolve_current_macs(self) -> None:
        """ค้นหาชื่อผู้ผลิตของ MAC Address ทั้งหมด"""
        if not self._current_topo:
            self.status_lbl.setText("⚠️ ยังไม่มีแผนผัง")
            return
        self.status_lbl.setText("⏳ กำลังค้นหา Vendor จาก MAC...")
        self._submit(resolve_map_macs_task, self._on_macs_resolved, self._current_topo, True)

    def _on_macs_resolved(self, res: dict[str, Any]) -> None:
        self._current_topo = res["topo"]
        self.devices_table.set_rows(res["devices"])
        self.redraw_canvas()
        self.status_lbl.setText("✅ อัปเดตชื่อผู้ผลิต MAC เรียบร้อย")

    def export_png_dialog(self, out_path: str | None = None) -> str:
        """บันทึกแผนผังเป็น PNG ลง OUTPUT_DIR โดยปลอดภัยแม้ CWD อ่านได้อย่างเดียว"""
        target = out_path
        if not target:
            os.makedirs(ne_paths.OUTPUT_DIR, exist_ok=True)
            default_png = os.path.join(ne_paths.OUTPUT_DIR, "topology.png")
            target, _ = QFileDialog.getSaveFileName(self, "Export Topology PNG", default_png, "PNG Images (*.png)")
        if not target:
            return ""
        saved = self.view.export_png(target)
        self.status_lbl.setText(f"✅ บันทึก PNG แล้ว: {saved}")
        return saved

    def export_svg_dialog(self, out_path: str | None = None) -> str:
        """บันทึกแผนผังเป็น SVG ลง OUTPUT_DIR โดยปลอดภัยแม้ CWD อ่านได้อย่างเดียว"""
        target = out_path
        if not target:
            os.makedirs(ne_paths.OUTPUT_DIR, exist_ok=True)
            default_svg = os.path.join(ne_paths.OUTPUT_DIR, "topology.svg")
            target, _ = QFileDialog.getSaveFileName(self, "Export Topology SVG", default_svg, "SVG Files (*.svg)")
        if not target:
            return ""
        saved = self.view.export_svg(target)
        self.status_lbl.setText(f"✅ บันทึก SVG แล้ว: {saved}")
        return saved
