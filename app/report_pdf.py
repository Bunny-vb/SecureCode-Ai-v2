"""ReportLab PDF security report generator."""

from __future__ import annotations

import io
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)
from xml.sax.saxutils import escape

from app.security import format_datetime_ampm


_SEV_COLORS = {
    "Critical": colors.HexColor("#dc2626"),
    "High": colors.HexColor("#ea580c"),
    "Medium": colors.HexColor("#d97706"),
    "Low": colors.HexColor("#2563eb"),
    "Informational": colors.HexColor("#64748b"),
}


def generate_pdf_report(review: dict[str, Any]) -> bytes:
    """Build a structured, downloadable PDF security report for a code review."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=letter,
        rightMargin=0.6 * inch,
        leftMargin=0.6 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
        title=f"Security Report - {review['project_name']}",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Heading1"],
        fontSize=19,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=6,
    )
    subtitle_style = ParagraphStyle(
        "ReportSub",
        parent=styles["Normal"],
        fontSize=10,
        textColor=colors.HexColor("#475569"),
        spaceAfter=14,
    )
    h2_style = ParagraphStyle(
        "SectionH2",
        parent=styles["Heading2"],
        fontSize=13,
        textColor=colors.HexColor("#1e293b"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "Body",
        parent=styles["Normal"],
        fontSize=9.5,
        leading=13.5,
        textColor=colors.HexColor("#1e293b"),
    )
    code_style = ParagraphStyle(
        "CodeBlock",
        parent=styles["Code"],
        fontName="Courier",
        fontSize=8.3,
        leading=11,
        backColor=colors.HexColor("#f1f5f9"),
        textColor=colors.HexColor("#0f172a"),
        leftIndent=6,
        rightIndent=6,
        spaceBefore=3,
        spaceAfter=5,
    )

    story: list[Any] = []

    # Header
    story.append(Paragraph("AI-Powered Secure Code Review Report", title_style))
    story.append(
        Paragraph(
            f"Generated on {escape(format_datetime_ampm(str(review['created_at'])))} &bull; Engine: {escape(str(review.get('ai_provider', 'local')))}",
            subtitle_style,
        )
    )

    # Metadata summary table
    meta_data = [
        ["Project Name", Paragraph(escape(str(review["project_name"])), body_style), "Security Score", f"{review['security_score']}/100 ({review['code_quality']})"],
        ["Filename", Paragraph(escape(str(review["filename"])), body_style), "Security Level", str(review["security_level"])],
        ["Language", str(review["language"]), "Total Lines of Code", str(review["total_lines"])],
        ["Total Vulnerabilities", str(review["total_vulnerabilities"]), "Scan Source", str(review.get("source_type", "upload")).upper()],
    ]
    meta_table = Table(meta_data, colWidths=[1.4 * inch, 2.2 * inch, 1.45 * inch, 2.25 * inch])
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#e2e8f0")),
                ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#e2e8f0")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(meta_table)
    story.append(Spacer(1, 10))

    # Severity Breakdown Table
    sev_data = [
        ["Critical", "High", "Medium", "Low", "Informational"],
        [
            str(review.get("critical_count", 0)),
            str(review.get("high_count", 0)),
            str(review.get("medium_count", 0)),
            str(review.get("low_count", 0)),
            str(review.get("info_count", 0)),
        ],
    ]
    sev_table = Table(sev_data, colWidths=[1.46 * inch] * 5)
    sev_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, 0), colors.HexColor("#fee2e2")),
                ("BACKGROUND", (1, 0), (1, 0), colors.HexColor("#ffedd5")),
                ("BACKGROUND", (2, 0), (2, 0), colors.HexColor("#fef3c7")),
                ("BACKGROUND", (3, 0), (3, 0), colors.HexColor("#dbeafe")),
                ("BACKGROUND", (4, 0), (4, 0), colors.HexColor("#f1f5f9")),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 9),
                ("FONTSIZE", (0, 1), (-1, 1), 12),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(sev_table)

    # Executive Summary
    story.append(Paragraph("Executive Security Summary", h2_style))
    summary_html = escape(str(review.get("summary", ""))).replace("\n", "<br/>")
    story.append(Paragraph(summary_html, body_style))

    # Detailed Findings
    vulns = review.get("vulnerabilities", [])
    story.append(Paragraph(f"Detected Vulnerabilities ({len(vulns)})", h2_style))

    if not vulns:
        story.append(
            Paragraph(
                "No vulnerabilities were detected in this source file. Security posture is strong.",
                body_style,
            )
        )
    else:
        for idx, v in enumerate(vulns, start=1):
            sev = str(v.get("severity", "Medium"))
            sev_hex = "#1e293b"
            if sev == "Critical":
                sev_hex = "#b91c1c"
            elif sev == "High":
                sev_hex = "#c2410c"
            elif sev == "Medium":
                sev_hex = "#b45309"
            elif sev == "Low":
                sev_hex = "#1d4ed8"

            header_html = (
                f"<b>{idx}. [{escape(sev)}] {escape(str(v['title']))}</b> "
                f"<font color='{sev_hex}'>({escape(str(v['cwe_id']))} &bull; "
                f"{escape(str(v['owasp_category']))} &bull; Line {v['line_number']})</font>"
            )
            story.append(Paragraph(header_html, body_style))
            story.append(Spacer(1, 3))
            story.append(Paragraph(f"<b>Vulnerable Code (Line {v['line_number']}):</b>", body_style))
            story.append(Preformatted(str(v["code_snippet"]), code_style, maxLineLength=90))
            story.append(
                Paragraph(
                    f"<b>What &amp; Why:</b> {escape(str(v['what_is']))} {escape(str(v['why_happens']))}<br/>"
                    f"<b>Exploit &amp; Impact:</b> {escape(str(v['how_exploit']))} {escape(str(v['damage']))}<br/>"
                    f"<b>Prevention:</b> {escape(str(v['prevention']))}",
                    body_style,
                )
            )
            story.append(Paragraph("<b>Suggested Secure Code:</b>", body_style))
            story.append(Preformatted(str(v["suggested_fix"]), code_style, maxLineLength=90))
            story.append(Spacer(1, 8))

    doc.build(story)
    return buf.getvalue()
