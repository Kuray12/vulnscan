"""
PDF report export — using weasyprint or fpdf2 fallback.
"""
from __future__ import annotations

from pathlib import Path
from typing import Optional


def export_pdf(
    result,
    output_path: str,
    title: str = "VulnScan Report",
) -> str:
    """
    Export scan result as PDF.

    Tries weasyprint first (better quality), falls back to fpdf2.
    """
    # Try weasyprint
    try:
        return _export_pdf_weasyprint(result, output_path, title)
    except (ImportError, OSError):
        pass

    # Fallback: fpdf2
    try:
        return _export_pdf_fpdf(result, output_path, title)
    except ImportError:
        pass

    # Last resort: write HTML and note
    raise ImportError("Install weasyprint or fpdf2 for PDF export")


def _export_pdf_weasyprint(result, output_path: str, title: str) -> str:
    """Export using weasyprint (HTML → PDF)."""
    from weasyprint import HTML

    from .report import render_html_report
    html = render_html_report(result)

    HTML(string=html).write_pdf(output_path)
    return output_path


def _export_pdf_fpdf(result, output_path: str, title: str) -> str:
    """Export using fpdf2 (simple text-based PDF)."""
    from fpdf import FPDF

    # Sanitize text for latin-1 (Helvetica core font)
    def clean(text: str) -> str:
        return (text
                .replace("→", "->")
                .replace("⬆", "^")
                .replace("⬇", "v")
                .replace("🔴", "[C]")
                .replace("🟠", "[H]")
                .replace("🟡", "[M]")
                .replace("🔵", "[L]")
                .replace("⚪", "[I]")
                .replace("✅", "[OK]")
                .replace("❌", "[X]")
                .replace("📊", "")
                .replace("📈", "")
                .replace("🆕", "[NEW]")
                .replace("🔄", "[CHG]")
                .replace("🔌", "")
                .replace("·", "-")
                .replace("—", "-")
                .replace("…", "..."))

    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    # Title
    pdf.set_font("Helvetica", "B", 20)
    pdf.cell(0, 12, clean(title), ln=True, align="C")
    pdf.ln(5)

    # Meta
    pdf.set_font("Helvetica", "", 10)
    w = pdf.epw
    pdf.cell(w, 6, f"Target: {clean(result.target.host)}", ln=True)
    pdf.cell(w, 6, f"Scan ID: {result.scan_id}", ln=True)
    pdf.cell(w, 6, f"Duration: {result.duration_seconds}s", ln=True)
    pdf.cell(w, 6, f"Risk Score: {result.risk_score}/100", ln=True)
    pdf.ln(5)

    # Severity summary
    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(w, 8, "Severity Summary", ln=True)
    pdf.set_font("Helvetica", "", 10)
    for sev, count in result.severity_counts.items():
        if count > 0:
            pdf.cell(w, 6, f"  {sev}: {count}", ln=True)
    pdf.ln(5)

    # Findings
    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(w, 8, "Findings", ln=True)

    for f in result.findings:
        if f.severity.value == "Info":
            continue

        pdf.ln(3)
        pdf.set_font("Helvetica", "B", 11)
        pdf.set_text_color(
            *(214, 69, 77) if f.severity.value == "Critical" else
            (247, 107, 21) if f.severity.value == "High" else
            (255, 178, 36) if f.severity.value == "Medium" else
            (59, 130, 246)
        )
        pdf.cell(w, 6, f"[{f.severity.value}] {clean(f.title[:70])}", ln=True)

        pdf.set_text_color(80, 80, 80)
        pdf.set_font("Helvetica", "", 9)
        if f.cvss_score:
            pdf.cell(w, 5, f"  CVSS: {f.cvss_score}", ln=True)
        if f.description:
            desc = clean(f.description[:200]) + ("..." if len(f.description) > 200 else "")
            pdf.multi_cell(w, 5, desc)
        if f.solution:
            pdf.set_text_color(13, 148, 136)
            sol = clean(f.solution[:200]) + ("..." if len(f.solution) > 200 else "")
            pdf.multi_cell(w, 5, sol)
            pdf.set_text_color(80, 80, 80)

    pdf.set_text_color(0, 0, 0)

    pdf.output(output_path)
    return output_path


def export_pdf_from_html(html_path: str, pdf_path: str) -> str:
    """Convert existing HTML report to PDF using weasyprint."""
    try:
        from weasyprint import HTML
        HTML(filename=html_path).write_pdf(pdf_path)
        return pdf_path
    except ImportError:
        raise ImportError("Install weasyprint: pip install weasyprint")