"""One-page PDF summary template.

Builds the report from source results + labels, verifies the page count, and
trims lowest-priority rows until it fits on ONE page. Swap this module out to
change the report without touching sources or the store.
"""
from __future__ import annotations

import io
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import urlparse
from xml.sax.saxutils import escape

from pypdf import PdfReader
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .sources import is_critical, severity_rank

MONTHS = ["Jan.", "Feb.", "March", "April", "May", "June", "July", "Aug.", "Sept.", "Oct.", "Nov.", "Dec."]
DAYS = ["Mon.", "Tue.", "Wed.", "Thu.", "Fri.", "Sat.", "Sun."]


def fmt_et(dt: datetime | None, with_day: bool = True) -> str:
    """e.g. 'Tue., Nov. 10, 2026, 7:00 a.m. ET' (dt must already be Eastern)."""
    if dt is None:
        return "none (first run)"
    hour = dt.hour % 12 or 12
    ampm = "a.m." if dt.hour < 12 else "p.m."
    day = f"{DAYS[dt.weekday()]}, " if with_day else ""
    return f"{day}{MONTHS[dt.month - 1]} {dt.day}, {dt.year}, {hour}:{dt.minute:02d} {ampm} ET"


@dataclass
class Summary:
    new_items: list          # Records labelled New, priority-ordered
    critical_items: list
    no_change_products: list  # (product, previously_reported_count)
    status_line: str
    top_action: str
    source_notes: list
    generated_et: datetime
    since_et: datetime | None

    @property
    def counts_line(self) -> str:
        return f"{len(self.new_items)} new updates | {len(self.critical_items)} critical"


def priority_key(r):
    return (severity_rank(r.severity), r.release_date)


def build_summary(results, generated_et, since_et) -> Summary:
    new_items, no_change = [], []
    for res in results:
        if res.status != "OK":
            continue
        new = [r for r in res.records if r.label == "New"]
        new_items.extend(new)
        if not new:
            no_change.append((res.product, len(res.records)))
    new_items.sort(key=priority_key, reverse=True)
    critical = [r for r in new_items if is_critical(r.severity)]
    failed = [res for res in results if res.status != "OK"]

    if critical:
        r = critical[0]
        top = f"Apply {r.product} {r.name} now (vendor severity: Critical)."
    elif new_items:
        r = new_items[0]
        top = f"Review and schedule {r.product} {r.name} (vendor severity: {r.severity})."
    elif failed:
        top = "Manually check failed source(s): " + ", ".join(f.name for f in failed) + "."
    else:
        top = "No action required: no new updates since last run."

    status = " | ".join(f"{res.name}: OK" if res.status == "OK" else f"{res.name}: FAILED ({res.reason})"
                        for res in results)
    notes = [n for res in results for n in res.notes]
    return Summary(new_items, critical, no_change, status, top, notes, generated_et, since_et)


# --------------------------------------------------------------------------- rendering

def _styles():
    base = dict(fontName="Helvetica", fontSize=8, leading=10)
    return {
        "title": ParagraphStyle("t", fontName="Helvetica-Bold", fontSize=15, leading=18, spaceAfter=3),
        "hdr": ParagraphStyle("h", **base),
        "notice": ParagraphStyle("n", fontName="Helvetica-Oblique", fontSize=8, leading=10,
                                 textColor=colors.HexColor("#8a1c1c")),
        "h2": ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=10, leading=12, spaceBefore=6, spaceAfter=2),
        "body": ParagraphStyle("b", **base),
        "cell": ParagraphStyle("c", fontName="Helvetica", fontSize=7, leading=8.5),
        "cellb": ParagraphStyle("cb", fontName="Helvetica-Bold", fontSize=7, leading=8.5),
    }


def _short_url(url: str) -> str:
    p = urlparse(url)
    path = p.path if len(p.path) <= 28 else p.path[:26] + "…"
    return p.netloc + path


def _render(s: Summary, report_cfg: dict, n_priority: int, n_rows: int, n_notes: int) -> bytes:
    st = _styles()
    E = lambda t: escape(str(t))   # all fetched text is escaped: data only, never markup
    flow = [
        Paragraph(E(report_cfg["title"]), st["title"]),
        Paragraph(E(report_cfg["prepared_for"]), st["hdr"]),
        Paragraph(f"<b>Report generated:</b> {E(fmt_et(s.generated_et))}", st["hdr"]),
        Paragraph(f"<b>Coverage window:</b> Since last run: {E(fmt_et(s.since_et))}", st["hdr"]),
        Paragraph(f"<b>At a glance:</b> {E(s.counts_line)}", st["hdr"]),
        Paragraph(f"<b>Top action:</b> {E(s.top_action)}", st["hdr"]),
        Paragraph(f"<b>Sources checked:</b> {E(s.status_line)}", st["hdr"]),
        Paragraph(E(report_cfg["generated_by"]), st["hdr"]),
        Paragraph(E(report_cfg["verification_notice"]), st["notice"]),
    ]

    flow.append(Paragraph("1. Priority actions", st["h2"]))
    if s.critical_items:
        for r in s.critical_items[:n_priority]:
            flow.append(Paragraph(
                f"• Apply <b>{E(r.product)}</b> {E(r.name)} ({E(r.release_date)}, Critical; {E(r.note)}) "
                f'<link href="{E(r.source_url)}" color="blue">[source]</link>', st["body"]))
    else:
        flow.append(Paragraph("No new critical items this run.", st["body"]))

    flow.append(Paragraph("2. New updates by product", st["h2"]))
    if s.new_items:
        head = ["Product", "Update / build", "Release date", "Severity", "Source", "Retrieved"]
        rows = [[Paragraph(h, st["cellb"]) for h in head]]
        for r in sorted(s.new_items[:n_rows], key=lambda r: (r.product, r.release_date), reverse=False):
            rows.append([
                Paragraph(E(r.product), st["cell"]),
                Paragraph(E(r.name) + (f"<br/><font color='#555555'>{E(r.note)}</font>" if r.note else ""), st["cell"]),
                Paragraph(E(r.release_date), st["cell"]),
                Paragraph(f"<b>{E(r.severity)}</b>" if is_critical(r.severity) else E(r.severity), st["cell"]),
                Paragraph(f'<link href="{E(r.source_url)}" color="blue">{E(_short_url(r.source_url))}</link>', st["cell"]),
                Paragraph(E(r.retrieved[:10]), st["cell"]),
            ])
        t = Table(rows, colWidths=[1.2 * inch, 2.05 * inch, 0.7 * inch, 0.65 * inch, 1.9 * inch, 0.8 * inch], repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e6ebf0")),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#b0b8c0")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 1.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 1.5),
        ]))
        flow.append(t)
    else:
        flow.append(Paragraph("No new updates since last run.", st["body"]))

    flow.append(Paragraph("3. No change", st["h2"]))
    if s.no_change_products:
        flow.append(Paragraph("; ".join(f"{E(p)} ({n} previously reported)" for p, n in s.no_change_products), st["body"]))
    else:
        flow.append(Paragraph("None - every successfully checked product had new items.", st["body"]))

    flow.append(Paragraph("4. Source notes", st["h2"]))
    notes = s.source_notes[:n_notes] or ["No errors, retries, timeouts, or unparseable data."]
    for n in notes:
        flow.append(Paragraph("• " + E(n), st["body"]))

    hidden_notes = len(s.source_notes) - min(n_notes, len(s.source_notes))
    if hidden_notes:
        flow.append(Paragraph(f"• {hidden_notes} more source notes in run_log.jsonl.", st["body"]))
    omitted = _omitted(s, n_priority, n_rows)
    if omitted:
        flow.append(Spacer(1, 4))
        flow.append(Paragraph(f"<b>{omitted} additional items; see source links.</b>", st["body"]))

    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=letter, leftMargin=0.5 * inch, rightMargin=0.5 * inch,
                      topMargin=0.45 * inch, bottomMargin=0.45 * inch,
                      title=report_cfg["title"], author="AgAlert Tracker v1.0").build(flow)
    return buf.getvalue()


def _omitted(s: Summary, n_priority: int, n_rows: int) -> int:
    """Updates not shown anywhere on the page (an item counts as shown if it
    appears in the table or the priority list)."""
    shown = {id(r) for r in s.new_items[:n_rows]} | {id(r) for r in s.critical_items[:n_priority]}
    return sum(1 for r in s.new_items if id(r) not in shown)


def page_count(pdf: bytes) -> int:
    return len(PdfReader(io.BytesIO(pdf)).pages)


def render_one_page(s: Summary, report_cfg: dict) -> tuple[bytes, int]:
    """Render, check page count, and trim lowest-priority content until the
    PDF is exactly one page. Returns (pdf_bytes, items_omitted)."""
    n_p, n_r, n_n = len(s.critical_items), len(s.new_items), len(s.source_notes)
    while True:
        pdf = _render(s, report_cfg, n_p, n_r, n_n)
        if page_count(pdf) == 1:
            return pdf, _omitted(s, n_p, n_r)
        # Trim order: source notes beyond 3, then table rows, then priority lines.
        if n_n > 3:
            n_n -= 1
        elif n_r > 0:
            n_r -= 1
        elif n_p > 1:
            n_p -= 1
        elif n_n > 0:
            n_n -= 1
        else:
            raise RuntimeError("Header alone exceeds one page; refusing to produce a multi-page PDF")
