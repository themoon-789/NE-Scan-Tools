#!/usr/bin/env python3
"""
NE_Scan Desktop — Native Engineering Toolkit Tabs
=================================================
ฟอร์ม Native ครบ 24 เครื่องมือใน 4 หมวด (Diagnostics, SNMP/MIB/Switch, DNS/WHOIS/IPAM,
Syslog/Traps/NetFlow/Config/Type-7/TFTP) พร้อม QPainter Gauge/Chart และ Export CSV
"""

from __future__ import annotations

from typing import Any, Callable

from PySide6.QtCore import QThreadPool
from PySide6.QtWidgets import (
    QAbstractSpinBox,
    QCheckBox,
    QComboBox,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from ne_desktop.theme import mono_font
from ne_desktop.widgets import (
    LineChartWidget,
    NumericDoubleSpinBox,
    NumericSpinBox,
    RadialGaugeWidget,
    ResultsTableWidget,
)
from ne_desktop.workers import FunctionWorker, run_toolkit_action


def _line(default: str = "", placeholder: str = "") -> QLineEdit:
    w = QLineEdit(default)
    if placeholder:
        w.setPlaceholderText(placeholder)
    return w


def _spin(val: int, lo: int, hi: int) -> NumericSpinBox:
    return NumericSpinBox(lo, hi, val)


def _dspin(val: float, lo: float, hi: float) -> NumericDoubleSpinBox:
    return NumericDoubleSpinBox(lo, hi, val, step=0.1)


def _combo(items: list[str], default: str | None = None) -> QComboBox:
    w = QComboBox()
    w.addItems(items)
    if default and default in items:
        w.setCurrentText(default)
    return w


def _check(text: str, checked: bool = False) -> QCheckBox:
    w = QCheckBox(text)
    w.setChecked(checked)
    return w


def _text(placeholder: str = "") -> QPlainTextEdit:
    w = QPlainTextEdit()
    w.setPlaceholderText(placeholder)
    w.setMinimumHeight(74)
    w.setMaximumHeight(120)
    w.setFont(mono_font(11))
    return w


def _build_form(fields: list[tuple[str, QWidget]]) -> QWidget:
    wrap = QWidget()
    wrap.setObjectName("TransparentWrap")
    form = QFormLayout(wrap)
    form.setContentsMargins(0, 4, 0, 4)
    for label, widget in fields:
        form.addRow(label, widget)
    return wrap


class ToolkitDomainWidget(QWidget):
    """แผงเครื่องมือวิศวกรรมเครือข่าย Native พร้อม dynamic QStackedWidget และกราฟ"""

    def __init__(
        self,
        title: str,
        subtitle: str,
        actions: list[tuple[str, str, list[tuple[str, QWidget]], Callable[[], dict[str, Any]]]],
        thread_pool: QThreadPool,
        *,
        show_gauge: bool = False,
        show_chart: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.pool = thread_pool
        self._param_getters: dict[str, Callable[[], dict[str, Any]]] = {}
        self._action_ids: list[str] = []
        self._active_workers: list[FunctionWorker] = []

        lay = QVBoxLayout(self)
        lay.setSpacing(10)

        lbl_t = QLabel(title)
        lbl_t.setObjectName("PageTitle")
        lbl_s = QLabel(subtitle)
        lbl_s.setObjectName("MutedText")
        lay.addWidget(lbl_t)
        lay.addWidget(lbl_s)

        card = QFrame()
        card.setObjectName("Card")
        c_lay = QVBoxLayout(card)
        c_lay.setContentsMargins(14, 12, 14, 12)
        c_lay.setSpacing(8)

        top = QHBoxLayout()
        self.action_combo = QComboBox()
        self.run_btn = QPushButton("▶ รันคำสั่ง")
        self.run_btn.setObjectName("PrimaryBtn")
        top.addWidget(self.action_combo, 1)
        top.addWidget(self.run_btn)
        c_lay.addLayout(top)

        self.form_stack = QStackedWidget()
        for act_id, act_label, fields, getter in actions:
            self._action_ids.append(act_id)
            self._param_getters[act_id] = getter
            self.action_combo.addItem(act_label, act_id)
            self.form_stack.addWidget(_build_form(fields))
        c_lay.addWidget(self.form_stack)

        self.status_lbl = QLabel("พร้อมใช้งาน")
        self.status_lbl.setObjectName("StatusBanner")
        c_lay.addWidget(self.status_lbl)
        lay.addWidget(card)

        self.gauge = RadialGaugeWidget()
        self.gauge.setVisible(False)
        if show_gauge:
            lay.addWidget(self.gauge)

        self.chart = LineChartWidget()
        self.chart.setVisible(False)
        if show_chart:
            lay.addWidget(self.chart)

        self.extra_text = QPlainTextEdit()
        self.extra_text.setReadOnly(True)
        self.extra_text.setMaximumHeight(130)
        self.extra_text.setFont(mono_font(11))
        self.extra_text.setVisible(False)
        lay.addWidget(self.extra_text)

        self.table = ResultsTableWidget("ผลลัพธ์")
        lay.addWidget(self.table, 1)

        self.action_combo.currentIndexChanged.connect(self.form_stack.setCurrentIndex)
        self.run_btn.clicked.connect(self.execute_current)

    def apply_theme(self, theme_name: str | None = None) -> None:
        """อัปเดตกราฟ เกจ และสีความรุนแรงในตารางเมื่อสลับธีม"""
        self.gauge.update()
        self.chart.update()
        self.table.refresh_theme(theme_name)

    def current_action(self) -> str:
        return self._action_ids[self.action_combo.currentIndex()]

    def execute_current(self) -> None:
        """เรียกใช้ action ที่เลือกผ่าน QThreadPool"""
        active_form = self.form_stack.currentWidget()
        if active_form is not None:
            for sb in active_form.findChildren(QAbstractSpinBox):
                sb.interpretText()
        act = self.current_action()
        params = self._param_getters[act]()
        self.status_lbl.setText(f"⏳ กำลังรัน {act}...")
        self.extra_text.setVisible(False)
        self.gauge.set_gauges([])
        self.chart.setVisible(False)

        worker = FunctionWorker(run_toolkit_action, act, params)
        self._active_workers.append(worker)

        def _done(data: dict[str, Any]) -> None:
            if worker in self._active_workers:
                self._active_workers.remove(worker)
            self._render_result(data)

        def _err(msg: str) -> None:
            if worker in self._active_workers:
                self._active_workers.remove(worker)
            self.status_lbl.setText(f"❌ {msg}")

        worker.signals.finished.connect(_done)
        worker.signals.error.connect(_err)
        self.pool.start(worker)

    def _render_result(self, data: dict[str, Any]) -> None:
        self.status_lbl.setText(f"✅ {data.get('summary', 'สำเร็จ')}")
        if data.get("gauges"):
            self.gauge.set_gauges(data["gauges"])
        if data.get("series"):
            self.chart.setVisible(True)
            self.chart.set_data(data["series"], data.get("warning_threshold"), data.get("critical_threshold"))
        extras: list[str] = []
        for w in data.get("warnings") or []:
            extras.append(f"⚠️ {w}")
        for key in ("unified_diff", "decrypted", "encrypted", "updated_text", "text"):
            if data.get(key):
                extras.append(f"=== {key} ===\n{data[key]}")
        if extras:
            self.extra_text.setPlainText("\n\n".join(extras))
            self.extra_text.setVisible(True)
        self.table.set_rows(data.get("rows") or [], export_csv=data.get("export_csv"))


def build_diagnostics_tab(pool: QThreadPool) -> ToolkitDomainWidget:
    """สร้างแท็บ Diagnostics (Ping RTT/Jitter, Traceroute, Availability, WoL, TCP Reset)"""
    p_tgt, p_cnt, p_to = _line("127.0.0.1"), _spin(4, 1, 1000), _dspin(1.0, 0.1, 60.0)
    t_tgt, t_hops, t_prb = _line("127.0.0.1"), _spin(20, 1, 64), _spin(2, 1, 20)
    a_tgt, a_mth, a_prt, a_chk, a_com = _line("127.0.0.1"), _combo(["tcp", "icmp", "snmp"]), _spin(80, 1, 65535), _spin(2, 1, 100), _line("public")
    w_mac, w_bc, w_prt, w_rep = _line("", "AA:BB:CC:DD:EE:FF"), _line("255.255.255.255"), _spin(9, 1, 65535), _spin(1, 1, 20)
    r_tgt, r_mode, r_com, r_prt = _line("127.0.0.1"), _combo(["list", "reset"]), _line("private"), _spin(161, 1, 65535)
    r_lip, r_lpt, r_rip, r_rpt = _line(""), _spin(0, 0, 65535), _line(""), _spin(0, 0, 65535)

    return ToolkitDomainWidget(
        "🩺 Diagnostics — Ping, Traceroute, Availability & WoL",
        "วินิจฉัยเครือข่ายข้ามระบบปฏิบัติการพร้อมกราฟ Latency/RTT Native",
        [
            ("ping", "Ping Monitor (RTT / Jitter)", [("Targets", p_tgt), ("Count", p_cnt), ("Timeout (s)", p_to)], lambda: {"targets": p_tgt.text(), "count": p_cnt.value(), "timeout_sec": p_to.value()}),
            ("traceroute", "Traceroute / Tracert", [("Target", t_tgt), ("Max Hops", t_hops), ("Probes", t_prb)], lambda: {"target": t_tgt.text(), "max_hops": t_hops.value(), "probes": t_prb.value()}),
            ("availability", "Availability Monitor (Uptime %)", [("Targets", a_tgt), ("Method", a_mth), ("Port", a_prt), ("Checks", a_chk), ("Community", a_com)], lambda: {"targets": a_tgt.text(), "check_method": a_mth.currentText(), "port": a_prt.value(), "checks": a_chk.value(), "community": a_com.text()}),
            ("wol", "Wake-on-LAN (Magic Packet)", [("MAC Address", w_mac), ("Broadcast IP", w_bc), ("Port", w_prt), ("Repeat", w_rep)], lambda: {"mac": w_mac.text(), "broadcast_ip": w_bc.text(), "port": w_prt.value(), "repeat": w_rep.value()}),
            ("tcp_reset", "TCP Sessions / Remote Reset", [("Target", r_tgt), ("Mode", r_mode), ("Community", r_com), ("SNMP Port", r_prt), ("Local IP", r_lip), ("Local Port", r_lpt), ("Remote IP", r_rip), ("Remote Port", r_rpt)], lambda: {"target": r_tgt.text(), "mode": r_mode.currentText(), "community": r_com.text(), "port": r_prt.value(), "local_ip": r_lip.text(), "local_port": r_lpt.value(), "remote_ip": r_rip.text(), "remote_port": r_rpt.value()}),
        ],
        pool,
        show_chart=True,
    )


def build_snmp_tab(pool: QThreadPool) -> ToolkitDomainWidget:
    """สร้างแท็บ SNMP, MIB Explorer (20 โมดูล), Switch Port Mapper & Health Gauge"""
    mv_q, mv_m = _line("sysDescr"), _line("", "เช่น SNMPv2-MIB")
    mw_t, mw_c, mw_o, mw_p, mw_max = _line("127.0.0.1"), _line("public"), _line("1.3.6.1.2.1.1"), _spin(161, 1, 65535), _spin(200, 1, 2000)
    sb_t, sb_c, sb_o, sb_op, sb_v, sb_vt, sb_p = _line("127.0.0.1"), _line("public"), _line("1.3.6.1.2.1.1.1.0"), _combo(["get", "getnext", "walk", "set"]), _line(""), _combo(["str", "int", "ip", "oid", "gauge32", "counter32", "timeticks"]), _spin(161, 1, 65535)
    ms_t, ms_m, ms_c, ms_p = _line("127.0.0.1"), _line("SNMPv2-MIB,IF-MIB,IP-MIB,TCP-MIB,BRIDGE-MIB"), _line("public"), _spin(161, 1, 65535)
    sm_t, sm_c, sm_md, sm_ct, sm_nm, sm_lc, sm_p = _line("127.0.0.1"), _line("private"), _combo(["get", "set"]), _line(""), _line(""), _line(""), _spin(161, 1, 65535)
    sw_t, sw_c, sw_p = _line("127.0.0.1/30"), _line("public,private"), _spin(161, 1, 65535)
    sp_sw, sp_c, sp_rt, sp_p, sp_cv, sp_vl = _line("127.0.0.1"), _line("public"), _line(""), _spin(161, 1, 65535), _check("Cisco @vlan indexing", False), _line("", "เช่น 1,10,20")
    sn_t, sn_c, sn_p = _line("127.0.0.1"), _line("public"), _spin(161, 1, 65535)
    pp_rt, pp_dst, pp_c, pp_cnt, pp_p = _line("127.0.0.1"), _line("8.8.8.8"), _line("private"), _spin(5, 1, 100), _spin(161, 1, 65535)
    hl_t, hl_c, hl_p = _line("127.0.0.1"), _line("public"), _spin(161, 1, 65535)
    og_t, og_o, og_c, og_s, og_i, og_p = _line("127.0.0.1"), _line("1.3.6.1.2.1.1.3.0"), _line("public"), _spin(3, 1, 200), _dspin(0.2, 0.1, 10.0), _spin(161, 1, 65535)

    return ToolkitDomainWidget(
        "📡 SNMP, MIB Explorer, Switch Port Mapper & Health",
        "ครบทั้ง 11 เครื่องมือ SNMP/MIB พร้อม Radial Gauge (CPU/RAM) และ Line Chart",
        [
            ("mib_view", "Offline MIB Search (20 Modules)", [("Query / OID", mv_q), ("MIB Module", mv_m)], lambda: {"query": mv_q.text(), "mib_name": mv_m.text()}),
            ("mib_walk", "MIB Walk", [("Target", mw_t), ("Community", mw_c), ("Root OID", mw_o), ("Port", mw_p), ("Max Objects", mw_max)], lambda: {"target": mw_t.text(), "community": mw_c.text(), "root_oid": mw_o.text(), "port": mw_p.value(), "max_objects": mw_max.value()}),
            ("snmp_browser", "SNMP Browser (GET/NEXT/WALK/SET)", [("Target", sb_t), ("Community", sb_c), ("OID", sb_o), ("Operation", sb_op), ("Set Value", sb_v), ("Value Type", sb_vt), ("Port", sb_p)], lambda: {"target": sb_t.text(), "community": sb_c.text(), "oid": sb_o.text(), "operation": sb_op.currentText(), "set_value": sb_v.text(), "value_type": sb_vt.currentText(), "port": sb_p.value()}),
            ("mib_scan", "MIB Module Scanner", [("Targets", ms_t), ("MIBs", ms_m), ("Community", ms_c), ("Port", ms_p)], lambda: {"targets": ms_t.text(), "mibs": ms_m.text(), "community": ms_c.text(), "port": ms_p.value()}),
            ("sysmib", "System MIBs (Get/Set)", [("Target", sm_t), ("Community", sm_c), ("Mode", sm_md), ("sysContact", sm_ct), ("sysName", sm_nm), ("sysLocation", sm_lc), ("Port", sm_p)], lambda: {"target": sm_t.text(), "community": sm_c.text(), "mode": sm_md.currentText(), "sys_contact": sm_ct.text(), "sys_name": sm_nm.text(), "sys_location": sm_lc.text(), "port": sm_p.value()}),
            ("snmp_sweep", "SNMP Subnet Sweep", [("Target CIDR/IP", sw_t), ("Communities", sw_c), ("Port", sw_p)], lambda: {"target": sw_t.text(), "communities": sw_c.text(), "port": sw_p.value()}),
            ("switch_map", "Switch Port Mapper (Cisco @vlan)", [("Switch IP", sp_sw), ("Community", sp_c), ("Router IP", sp_rt), ("Port", sp_p), ("Option", sp_cv), ("VLANs", sp_vl)], lambda: {"switch_ip": sp_sw.text(), "community": sp_c.text(), "router_ip": sp_rt.text(), "port": sp_p.value(), "cisco_vlan_indexing": sp_cv.isChecked(), "vlans": sp_vl.text()}),
            ("subnets", "Router Subnet List", [("Target Router", sn_t), ("Community", sn_c), ("Port", sn_p)], lambda: {"target": sn_t.text(), "community": sn_c.text(), "port": sn_p.value()}),
            ("proxy_ping", "Cisco Proxy Ping", [("Router IP", pp_rt), ("Destination IP", pp_dst), ("Community", pp_c), ("Count", pp_cnt), ("Port", pp_p)], lambda: {"router_ip": pp_rt.text(), "destination_ip": pp_dst.text(), "community": pp_c.text(), "count": pp_cnt.value(), "port": pp_p.value()}),
            ("health", "SNMP Host / Router Health + Gauge", [("Targets", hl_t), ("Community", hl_c), ("Port", hl_p)], lambda: {"targets": hl_t.text(), "community": hl_c.text(), "port": hl_p.value()}),
            ("oid_graph", "Custom OID Graph", [("Target", og_t), ("OID", og_o), ("Community", og_c), ("Samples", og_s), ("Interval (s)", og_i), ("Port", og_p)], lambda: {"target": og_t.text(), "oid": og_o.text(), "community": og_c.text(), "samples": og_s.value(), "interval_sec": og_i.value(), "port": og_p.value()}),
        ],
        pool,
        show_gauge=True,
        show_chart=True,
    )


def build_dns_ipam_tab(pool: QThreadPool) -> ToolkitDomainWidget:
    """สร้างแท็บ DNS Analyzer, WHOIS และ SQLite IPAM ครบทั้ง 6 โหมด"""
    dw_q, dw_t, dw_s, dw_w = _line("example.com"), _combo(["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "PTR", "SRV", "ANY"]), _line("", "Optional DNS Server"), _check("รวม WHOIS", True)
    ds_d, ds_s = _line("example.com"), _line("", "Optional DNS Server")
    da_d, da_s = _line("example.com"), _line("", "Optional DNS Server")
    ip_m, ip_sub, ip_addr, ip_mac, ip_host, ip_note, ip_days = (
        _combo(["list", "scan", "history", "reserve", "release", "detect_unused"]),
        _line("", "192.168.1.0/24"),
        _line("", "จำเป็นสำหรับ reserve/release"),
        _line("", "AA:BB:CC:DD:EE:FF"),
        _line("", "hostname"),
        _line("", "notes"),
        _spin(30, 1, 3650),
    )

    return ToolkitDomainWidget(
        "🌍 DNS Analyzer, WHOIS & IPAM (SQLite)",
        "วิเคราะห์ DNS Delegation/Audit, WHOIS Lookup และจัดการวงจร IP Address",
        [
            ("dns_whois", "DNS & WHOIS Lookup", [("Query", dw_q), ("Record Type", dw_t), ("DNS Server", dw_s), ("WHOIS", dw_w)], lambda: {"query": dw_q.text(), "record_type": dw_t.currentText(), "dns_server": dw_s.text(), "include_whois": dw_w.isChecked()}),
            ("dns_struct", "DNS Structure Analyzer", [("Domain", ds_d), ("DNS Server", ds_s)], lambda: {"domain": ds_d.text(), "dns_server": ds_s.text()}),
            ("dns_audit", "DNS Health Audit", [("Domain", da_d), ("DNS Server", da_s)], lambda: {"domain": da_d.text(), "dns_server": da_s.text()}),
            ("ipam", "IPAM Manager (SQLite)", [("Mode", ip_m), ("Subnet CIDR", ip_sub), ("IP Address", ip_addr), ("MAC Address", ip_mac), ("Hostname", ip_host), ("Notes", ip_note), ("Unused Days", ip_days)], lambda: {"mode": ip_m.currentText(), "subnet": ip_sub.text(), "ip_address": ip_addr.text(), "mac_address": ip_mac.text(), "hostname": ip_host.text(), "notes": ip_note.text(), "unused_days": ip_days.value()}),
        ],
        pool,
    )


def build_netops_tab(pool: QThreadPool) -> ToolkitDomainWidget:
    """สร้างแท็บ Syslog, Traps, NetFlow, Config Diff/Archive, Type-7 และ TFTP"""
    sl_m, sl_ip, sl_p, sl_d, sl_t, sl_pr, sl_msg, sl_q = _combo(["query", "listen", "send", "clear"]), _line("127.0.0.1"), _spin(1514, 1, 65535), _dspin(0.3, 0.05, 5.0), _line("127.0.0.1"), _combo(["udp", "tcp"]), _line(""), _line("")
    tr_m, tr_ip, tr_p, tr_d, tr_c = _combo(["query", "listen", "clear"]), _line("127.0.0.1"), _spin(1162, 1, 65535), _dspin(0.3, 0.05, 5.0), _line("")
    st_t, st_p, st_c, st_v, st_tp, st_m = _line("127.0.0.1"), _spin(1162, 1, 65535), _line("public"), _combo(["2c", "1"]), _combo(["link_down", "link_up", "cold_start", "warm_start", "auth_failure"]), _line("")
    nf_m, nf_ip, nf_p, nf_d, nf_fi, nf_fp = _combo(["query", "listen", "clear"]), _line("127.0.0.1"), _spin(2055, 1, 65535), _dspin(0.3, 0.05, 5.0), _line(""), _line("")
    cc_r, cc_s = _text("running-config..."), _text("startup-config...")
    ce_m, ce_dev, ce_txt, ce_f, ce_r, ce_id = _combo(["inspect", "search_replace", "archive", "list_archives", "get_archive"]), _line("device"), _text("Config content..."), _line(""), _line(""), _spin(0, 0, 999999)
    t7_m, t7_s, t7_txt = _combo(["decrypt", "encrypt"]), _spin(2, 0, 15), _text("Type-7 hash or plaintext...")
    tf_m, tf_ip, tf_h, tf_p, tf_d, tf_rd, tf_fn, tf_ct = _combo(["status", "list_files", "serve", "put", "get"]), _line("127.0.0.1"), _line("127.0.0.1"), _spin(1069, 1, 65535), _dspin(0.3, 0.05, 5.0), _line("", "ภายใน data/ หรือ output/"), _line("", "filename"), _text("Content for put...")

    return ToolkitDomainWidget(
        "🧰 Syslog, Traps, NetFlow, Config Diff/Archive, Type-7 & TFTP",
        "ศูนย์รวมงานปฏิบัติการเครือข่าย (Listener ทั้งหมดจำกัดเฉพาะ Loopback เพื่อความปลอดภัย)",
        [
            ("syslog", "Syslog Message Center", [("Mode", sl_m), ("Listen IP", sl_ip), ("Port", sl_p), ("Duration (s)", sl_d), ("Target (send)", sl_t), ("Protocol", sl_pr), ("Message", sl_msg), ("Search", sl_q)], lambda: {"mode": sl_m.currentText(), "listen_ip": sl_ip.text(), "port": sl_p.value(), "duration_sec": sl_d.value(), "target": sl_t.text(), "protocol": sl_pr.currentText(), "message": sl_msg.text(), "search": sl_q.text()}),
            ("traps", "SNMP Trap Receiver", [("Mode", tr_m), ("Listen IP", tr_ip), ("Port", tr_p), ("Duration (s)", tr_d), ("Community Filter", tr_c)], lambda: {"mode": tr_m.currentText(), "listen_ip": tr_ip.text(), "port": tr_p.value(), "duration_sec": tr_d.value(), "community": tr_c.text()}),
            ("send_trap", "Send SNMP Trap", [("Target", st_t), ("Port", st_p), ("Community", st_c), ("Version", st_v), ("Template", st_tp), ("Message", st_m)], lambda: {"target": st_t.text(), "port": st_p.value(), "community": st_c.text(), "version": st_v.currentText(), "template": st_tp.currentText(), "message": st_m.text()}),
            ("netflow", "NetFlow v5 Analytics", [("Mode", nf_m), ("Listen IP", nf_ip), ("Port", nf_p), ("Duration (s)", nf_d), ("Filter IP", nf_fi), ("Filter Proto", nf_fp)], lambda: {"mode": nf_m.currentText(), "listen_ip": nf_ip.text(), "port": nf_p.value(), "duration_sec": nf_d.value(), "filter_ip": nf_fi.text(), "filter_protocol": nf_fp.text()}),
            ("cfg_compare", "Config Compare (Unified Diff)", [("Running Config", cc_r), ("Startup Config", cc_s)], lambda: {"running_config": cc_r.toPlainText(), "startup_config": cc_s.toPlainText()}),
            ("cfg_edit", "Config Editor / Archive", [("Mode", ce_m), ("Device Name", ce_dev), ("Config Text", ce_txt), ("Find", ce_f), ("Replace", ce_r), ("Archive ID", ce_id)], lambda: {"mode": ce_m.currentText(), "device_name": ce_dev.text(), "config_text": ce_txt.toPlainText(), "find_text": ce_f.text(), "replace_text": ce_r.text(), "archive_id": ce_id.value() or None}),
            ("type7", "Cisco Type-7 (Decrypt / Encrypt)", [("Mode", t7_m), ("Salt", t7_s), ("Text / Hash / Config", t7_txt)], lambda: {"mode": t7_m.currentText(), "salt": t7_s.value(), "text": t7_txt.toPlainText()}),
            ("tftp", "TFTP Server / Client", [("Mode", tf_m), ("Listen IP", tf_ip), ("Host (put/get)", tf_h), ("Port", tf_p), ("Duration (s)", tf_d), ("Root Dir", tf_rd), ("Filename", tf_fn), ("Content (put)", tf_ct)], lambda: {"mode": tf_m.currentText(), "listen_ip": tf_ip.text(), "host": tf_h.text(), "port": tf_p.value(), "duration_sec": tf_d.value(), "root_dir": tf_rd.text(), "filename": tf_fn.text(), "content": tf_ct.toPlainText()}),
        ],
        pool,
        show_chart=True,
    )
