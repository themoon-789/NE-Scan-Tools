#!/usr/bin/env python3
"""
NE_Scan — Zero-Dependency Pure-Python PDF 1.4 Report Exporter
==============================================================
สร้างรายงาน Port Scan เป็นไฟล์ PDF มาตรฐาน (`%PDF-1.4` / Helvetica / xref)
โดยไม่พึ่งพาไลบรารีภายนอก (ReportLab / FPDF / WeasyPrint) และเขียนไฟล์ผ่าน
`ne_paths.out_path()` เพื่อรองรับ read-only CWD (`cwd=/`) ในแอป standalone
"""

from __future__ import annotations

from datetime import datetime
import os
from typing import Any

import ne_paths
import ne_version

PAGE_W = 595.28  # A4 width (pt)
PAGE_H = 841.89  # A4 height (pt)
MARGIN = 36.0

HIGH_RISK_PORTS = {21, 23, 69, 135, 139, 445, 512, 513, 514, 1433, 3306, 3389, 5432, 5900, 6379, 27017}
MEDIUM_RISK_PORTS = {22, 80, 161, 554, 8000, 8080, 8443}


def _ascii_clean(text: Any, max_len: int = 120) -> str:
    """Convert text safely to printable WinAnsi/ASCII for standard PDF Type1 fonts."""
    raw = str("" if text is None else text).replace("\r", " ").replace("\n", " ").replace("\t", " ")
    cleaned = "".join(ch if 32 <= ord(ch) <= 126 else "?" for ch in raw).strip()
    if max_len > 0 and len(cleaned) > max_len:
        return cleaned[: max(0, max_len - 3)] + "..."
    return cleaned


def _pdf_escape(text: str) -> str:
    """Escape PDF literal string special characters."""
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def classify_port_risk(port: int, service: str = "") -> str:
    """Classify discovered port risk level into HIGH, MEDIUM, or INFO."""
    p = int(port or 0)
    svc = str(service or "").lower()
    if p in HIGH_RISK_PORTS or any(tok in svc for tok in ("telnet", "smb", "rdp", "vnc", "redis", "mongo")):
        return "HIGH"
    if p in MEDIUM_RISK_PORTS:
        return "MEDIUM"
    return "INFO"


class SimplePDFWriter:
    """Minimal multi-page PDF 1.4 writer with standard Helvetica & Helvetica-Bold fonts."""

    def __init__(self) -> None:
        self._pages: list[list[str]] = []
        self._cur: list[str] = []
        self.y = PAGE_H - MARGIN
        self.new_page()

    def new_page(self) -> None:
        """Start a new A4 page and reset vertical cursor."""
        self._cur = []
        self._pages.append(self._cur)
        self.y = PAGE_H - MARGIN

    def rect(self, x: float, y: float, w: float, h: float, fill_rgb: tuple[float, float, float] | None = None, stroke_rgb: tuple[float, float, float] | None = None, lw: float = 0.6) -> None:
        """Draw a rectangle with optional fill and stroke."""
        self._cur.append(f"{lw:.2f} w")
        if fill_rgb is not None:
            self._cur.append(f"{fill_rgb[0]:.3f} {fill_rgb[1]:.3f} {fill_rgb[2]:.3f} rg")
        if stroke_rgb is not None:
            self._cur.append(f"{stroke_rgb[0]:.3f} {stroke_rgb[1]:.3f} {stroke_rgb[2]:.3f} RG")
        op = "B" if (fill_rgb is not None and stroke_rgb is not None) else ("f" if fill_rgb is not None else "S")
        self._cur.append(f"{x:.2f} {y:.2f} {w:.2f} {h:.2f} re {op}")

    def text(self, x: float, y: float, content: Any, size: float = 9.5, bold: bool = False, rgb: tuple[float, float, float] = (0.06, 0.09, 0.16), max_len: int = 120) -> None:
        """Draw a single line of text."""
        font_tag = "/F2" if bold else "/F1"
        safe = _pdf_escape(_ascii_clean(content, max_len=max_len))
        self._cur.append(
            f"BT {font_tag} {size:.1f} Tf {rgb[0]:.3f} {rgb[1]:.3f} {rgb[2]:.3f} rg "
            f"1 0 0 1 {x:.2f} {y:.2f} Tm ({safe}) Tj ET"
        )

    def to_bytes(self) -> bytes:
        """Serialize all pages into valid PDF 1.4 bytes with exact xref offsets."""
        total = len(self._pages)
        banner_note = f"NE_Scan {ne_version.format_version_banner()}  |  Port Scan Security Report"
        for idx, cmds in enumerate(self._pages, start=1):
            cmds.append("0.50 w 0.84 0.88 0.93 RG")
            cmds.append(f"{MARGIN:.2f} 28.00 m {PAGE_W - MARGIN:.2f} 28.00 l S")
            safe_l = _pdf_escape(_ascii_clean(banner_note, 90))
            safe_r = _pdf_escape(f"Page {idx} / {total}")
            cmds.append(f"BT /F1 8.0 Tf 0.39 0.45 0.55 rg 1 0 0 1 {MARGIN:.2f} 16.00 Tm ({safe_l}) Tj ET")
            cmds.append(f"BT /F1 8.0 Tf 0.39 0.45 0.55 rg 1 0 0 1 {PAGE_W - MARGIN - 48:.2f} 16.00 Tm ({safe_r}) Tj ET")

        objects: list[bytes] = []
        # 1: Catalog, 2: Pages, 3: Helvetica, 4: Helvetica-Bold
        objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
        page_refs = " ".join(f"{5 + i * 2} 0 R" for i in range(total))
        objects.append(f"<< /Type /Pages /Kids [{page_refs}] /Count {total} >>".encode("ascii"))
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
        objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")

        for i, cmds in enumerate(self._pages):
            stream = ("\n".join(cmds) + "\n").encode("latin-1", errors="replace")
            content_id = 6 + i * 2
            page_obj = (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W:.2f} {PAGE_H:.2f}] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> "
                f"/Contents {content_id} 0 R >>"
            ).encode("ascii")
            stream_obj = (
                f"<< /Length {len(stream)} >>\nstream\n".encode("ascii")
                + stream
                + b"endstream"
            )
            objects.append(page_obj)
            objects.append(stream_obj)

        buf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets: list[int] = [0]
        for idx, obj in enumerate(objects, start=1):
            offsets.append(len(buf))
            buf.extend(f"{idx} 0 obj\n".encode("ascii"))
            buf.extend(obj)
            buf.extend(b"\nendobj\n")

        xref_pos = len(buf)
        buf.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
        buf.extend(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
        buf.extend(
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n".encode("ascii")
        )
        return bytes(buf)


def _draw_table_section(
    pdf: SimplePDFWriter,
    title: str,
    rows: list[dict[str, Any]],
    proto: str,
) -> None:
    content_w = PAGE_W - 2 * MARGIN
    col_x = [MARGIN, MARGIN + 58, MARGIN + 114, MARGIN + 178, MARGIN + 292]
    headers = ["PORT", "RISK", "STATE", "SERVICE", "BANNER / DETAILS"]

    def _draw_header() -> None:
        pdf.text(MARGIN, pdf.y, title, size=11.5, bold=True, rgb=(0.04, 0.11, 0.22))
        pdf.y -= 18
        pdf.rect(MARGIN, pdf.y - 4, content_w, 18, fill_rgb=(0.07, 0.11, 0.20))
        for cx, h_lbl in zip(col_x, headers):
            pdf.text(cx + 5, pdf.y + 1, h_lbl, size=8.0, bold=True, rgb=(0.94, 0.96, 0.98))
        pdf.y -= 18

    if pdf.y < 110:
        pdf.new_page()
    _draw_header()

    if not rows:
        pdf.rect(MARGIN, pdf.y - 4, content_w, 18, fill_rgb=(0.96, 0.97, 0.99), stroke_rgb=(0.86, 0.89, 0.94))
        pdf.text(MARGIN + 8, pdf.y + 1, f"No open {proto} ports detected.", size=8.5, rgb=(0.39, 0.45, 0.55))
        pdf.y -= 26
        return

    for idx, row in enumerate(rows):
        if pdf.y < 56:
            pdf.new_page()
            _draw_header()
        port_num = int(row.get("port", 0) or 0)
        service = str(row.get("service") or "unknown")
        risk = classify_port_risk(port_num, service)
        state = str(row.get("state") or "open").upper()
        banner = str(row.get("banner") or "-")

        bg = (1.0, 1.0, 1.0) if idx % 2 == 0 else (0.96, 0.97, 0.99)
        pdf.rect(MARGIN, pdf.y - 4, content_w, 17, fill_rgb=bg, stroke_rgb=(0.89, 0.91, 0.95), lw=0.3)

        risk_rgb = (0.72, 0.11, 0.11) if risk == "HIGH" else ((0.71, 0.45, 0.04) if risk == "MEDIUM" else (0.02, 0.42, 0.63))
        pdf.text(col_x[0] + 5, pdf.y + 1, f"{port_num}/{proto}", size=8.5, bold=True)
        pdf.text(col_x[1] + 5, pdf.y + 1, risk, size=8.0, bold=True, rgb=risk_rgb)
        pdf.text(col_x[2] + 5, pdf.y + 1, state, size=8.0, rgb=(0.02, 0.59, 0.41))
        pdf.text(col_x[3] + 5, pdf.y + 1, service, size=8.2, max_len=24)
        pdf.text(col_x[4] + 5, pdf.y + 1, banner, size=7.8, rgb=(0.28, 0.34, 0.42), max_len=52)
        pdf.y -= 17
    pdf.y -= 14


def export_port_scan_pdf(
    target: str,
    tcp_results: list[dict[str, Any]],
    output_file: str,
    *,
    udp_results: list[dict[str, Any]] | None = None,
    preset: str = "",
    scan_time: str | None = None,
) -> str:
    """Export TCP/UDP port scan findings to a polished PDF 1.4 report."""
    resolved = ne_paths.out_path(output_file)
    if not resolved.lower().endswith(".pdf"):
        resolved += ".pdf"
    parent = os.path.dirname(resolved)
    if parent:
        ne_paths.ensure_dir(parent)

    ts = scan_time or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    tcp_list = sorted(tcp_results or [], key=lambda r: int(r.get("port", 0) or 0))
    udp_list = sorted(udp_results or [], key=lambda r: int(r.get("port", 0) or 0))
    all_rows = tcp_list + udp_list
    high_cnt = sum(1 for r in all_rows if classify_port_risk(r.get("port", 0), r.get("service", "")) == "HIGH")
    med_cnt = sum(1 for r in all_rows if classify_port_risk(r.get("port", 0), r.get("service", "")) == "MEDIUM")

    pdf = SimplePDFWriter()
    content_w = PAGE_W - 2 * MARGIN

    # Dark Navy 2027 Header Banner
    banner_h = 64.0
    pdf.rect(MARGIN, pdf.y - banner_h, content_w, banner_h, fill_rgb=(0.04, 0.07, 0.13))
    pdf.rect(MARGIN, pdf.y - banner_h, 5.0, banner_h, fill_rgb=(0.22, 0.74, 0.97))
    pdf.text(MARGIN + 16, pdf.y - 24, "NE_Scan Port Scan Security Report", size=16.5, bold=True, rgb=(0.95, 0.97, 0.99))
    meta_line = f"Target: {target}   |   Preset: {preset or 'default'}   |   Generated: {ts}"
    pdf.text(MARGIN + 16, pdf.y - 44, meta_line, size=9.0, rgb=(0.58, 0.72, 0.87), max_len=105)
    pdf.y -= banner_h + 16

    # 4 KPI Summary Cards
    gap = 10.0
    card_w = (content_w - 3 * gap) / 4.0
    card_h = 46.0
    kpis = [
        ("OPEN TCP PORTS", str(len(tcp_list)), (0.01, 0.41, 0.63)),
        ("OPEN UDP PORTS", str(len(udp_list)), (0.02, 0.59, 0.41)),
        ("HIGH RISK", str(high_cnt), (0.72, 0.11, 0.11) if high_cnt else (0.28, 0.34, 0.42)),
        ("MEDIUM RISK", str(med_cnt), (0.71, 0.45, 0.04) if med_cnt else (0.28, 0.34, 0.42)),
    ]
    for i, (lbl, val, accent) in enumerate(kpis):
        cx = MARGIN + i * (card_w + gap)
        pdf.rect(cx, pdf.y - card_h, card_w, card_h, fill_rgb=(0.96, 0.97, 0.99), stroke_rgb=(0.83, 0.87, 0.92))
        pdf.rect(cx, pdf.y - 3, card_w, 3, fill_rgb=accent)
        pdf.text(cx + 10, pdf.y - 16, lbl, size=7.2, bold=True, rgb=(0.39, 0.45, 0.55))
        pdf.text(cx + 10, pdf.y - 36, val, size=15.0, bold=True, rgb=accent)
    pdf.y -= card_h + 20

    _draw_table_section(pdf, "TCP Open Ports", tcp_list, "tcp")
    if udp_results is not None:
        _draw_table_section(pdf, "UDP Open Ports", udp_list, "udp")

    # Brief security summary box
    if pdf.y < 84:
        pdf.new_page()
    pdf.rect(MARGIN, pdf.y - 44, content_w, 44, fill_rgb=(0.94, 0.97, 1.0), stroke_rgb=(0.75, 0.86, 0.96))
    pdf.text(MARGIN + 10, pdf.y - 16, "Security Recommendation Summary", size=9.0, bold=True, rgb=(0.01, 0.41, 0.63))
    note = (
        "Close or restrict HIGH risk cleartext/admin services (Telnet, SMB, RDP, databases) behind VPN/firewall ACLs."
        if high_cnt > 0
        else "No HIGH risk cleartext or exposed database ports flagged in this scan. Keep services patched regularly."
    )
    pdf.text(MARGIN + 10, pdf.y - 32, note, size=8.0, rgb=(0.20, 0.25, 0.33), max_len=110)

    with open(resolved, "wb") as fh:
        fh.write(pdf.to_bytes())
    return resolved
