# backend/report_gen.py
"""
CyberShield — report_gen.py
Logic to convert assessment results into readable text or PDF format.
Uses reportlab for PDF generation (if available) or falls back to plain text.
"""

import os
import json
from datetime import datetime
from typing import Dict, Any, Optional

# Try to import reportlab for PDF generation
try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter, A4
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import inch
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False
    print("[ReportGen] reportlab not installed. PDF generation will use fallback text.")


class ReportGenerator:
    """Generate compliance assessment reports in various formats."""

    REPORTS_DIR = os.path.join(os.path.dirname(__file__), "..", "static", "reports")

    @classmethod
    def _ensure_reports_dir(cls):
        """Create reports directory if it doesn't exist."""
        os.makedirs(cls.REPORTS_DIR, exist_ok=True)

    @classmethod
    def generate_pdf(cls, assessment: Dict[str, Any]) -> Optional[str]:
        """
        Generate a PDF report for an assessment.

        Args:
            assessment: Assessment data dictionary from database

        Returns:
            Path to generated PDF file, or None if generation failed
        """
        cls._ensure_reports_dir()

        if not REPORTLAB_AVAILABLE:
            return cls._generate_text_report(assessment)

        try:
            filename = f"assessment_{assessment['id']}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
            filepath = os.path.join(cls.REPORTS_DIR, filename)

            # Create PDF document
            doc = SimpleDocTemplate(
                filepath,
                pagesize=letter,
                rightMargin=72,
                leftMargin=72,
                topMargin=72,
                bottomMargin=72
            )

            # Styles
            styles = getSampleStyleSheet()
            title_style = ParagraphStyle(
                'CustomTitle',
                parent=styles['Heading1'],
                fontSize=24,
                spaceAfter=30,
                textColor=colors.HexColor('#0a1628')
            )
            heading_style = ParagraphStyle(
                'CustomHeading',
                parent=styles['Heading2'],
                fontSize=16,
                spaceAfter=12,
                spaceBefore=12,
                textColor=colors.HexColor('#1e3a5f')
            )
            body_style = ParagraphStyle(
                'CustomBody',
                parent=styles['Normal'],
                fontSize=10,
                spaceAfter=6,
                leading=14
            )
            small_style = ParagraphStyle(
                'Small',
                parent=styles['Normal'],
                fontSize=8,
                textColor=colors.HexColor('#64748b')
            )

            story = []

            # Title
            story.append(Paragraph(f"Compliance Assessment Report", title_style))
            story.append(Paragraph(f"Assessment #{assessment['id']}", small_style))
            story.append(Spacer(1, 0.2 * inch))

            # Assessment Info
            story.append(Paragraph("Assessment Information", heading_style))
            info_data = [
                ["Business Name:", assessment.get('business_name', 'N/A')],
                ["Sector:", assessment.get('sector', 'N/A')],
                ["Company Size:", assessment.get('company_size', 'N/A')],
                ["Date:", assessment.get('created_at', 'N/A')],
                ["Risk Level:", assessment.get('risk_level', 'N/A')],
            ]
            info_table = Table(info_data, colWidths=[1.5 * inch, 4 * inch])
            info_table.setStyle(TableStyle([
                ('FONTNAME', (0, 0), (-1, -1), 'Helvetica'),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                ('TOPPADDING', (0, 0), (-1, -1), 4),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
                ('TEXTCOLOR', (0, 0), (0, -1), colors.HexColor('#475569')),
            ]))
            story.append(info_table)
            story.append(Spacer(1, 0.2 * inch))

            # Score Section
            story.append(Paragraph("Compliance Score", heading_style))
            score = assessment.get('score', 0)
            risk_level = assessment.get('risk_level', 'Not Assessed')
            score_text = f"Overall Score: <b>{score}/100</b> - {risk_level}"
            story.append(Paragraph(score_text, body_style))
            story.append(Spacer(1, 0.1 * inch))

            # Law-by-Law Breakdown
            law_scores = assessment.get('law_scores', {})
            if law_scores:
                story.append(Paragraph("Regulatory Framework Breakdown", heading_style))
                for law, law_score in law_scores.items():
                    story.append(Paragraph(f"<b>{law}</b>: {law_score}%", body_style))
                    story.append(Spacer(1, 0.05 * inch))
                story.append(Spacer(1, 0.1 * inch))

            # Recommendations
            recommendations = assessment.get('recommendations', [])
            if recommendations:
                story.append(Paragraph("Prioritized Recommendations", heading_style))

                critical_items = [r for r in recommendations if r.get('priority') == 'Critical']
                high_items = [r for r in recommendations if r.get('priority') in ['High', 'Medium']]

                if critical_items:
                    story.append(Paragraph("<b>Critical Actions (Immediate)</b>", body_style))
                    for i, rec in enumerate(critical_items, 1):
                        story.append(Paragraph(
                            f"{i}. <b>{rec.get('title', 'Action Required')}</b><br/>{rec.get('description', '')}",
                            body_style
                        ))
                        story.append(Spacer(1, 0.05 * inch))

                if high_items:
                    story.append(Paragraph("<b>High Priority Actions</b>", body_style))
                    for i, rec in enumerate(high_items, 1):
                        story.append(Paragraph(
                            f"{i}. <b>{rec.get('title', 'Action Required')}</b><br/>{rec.get('description', '')}",
                            body_style
                        ))
                        story.append(Spacer(1, 0.05 * inch))

            # Business Profile
            story.append(Paragraph("Business Profile", heading_style))
            regions = assessment.get('regions', [])
            regions_text = ", ".join(regions) if regions else "Not specified"
            story.append(Paragraph(f"<b>Regions of Operation:</b> {regions_text}", body_style))
            story.append(Paragraph(f"<b>Handles Personal Data:</b> {assessment.get('handles_personal_data', 'N/A')}", body_style))
            story.append(Paragraph(f"<b>Data Subjects:</b> {assessment.get('data_subjects', 'N/A')}", body_style))

            if assessment.get('notes'):
                story.append(Spacer(1, 0.1 * inch))
                story.append(Paragraph("<b>Additional Notes:</b>", body_style))
                story.append(Paragraph(assessment['notes'], body_style))

            # Disclaimer
            story.append(Spacer(1, 0.3 * inch))
            story.append(Paragraph("Legal Disclaimer", heading_style))
            story.append(Paragraph(
                "This report is for informational purposes only and does not constitute legal advice. "
                "Compliance requirements vary by jurisdiction and business context. Consult a qualified "
                "attorney for specific legal guidance regarding your organization's compliance obligations.",
                small_style
            ))
            story.append(Spacer(1, 0.1 * inch))
            story.append(Paragraph(
                f"Generated by CyberShield Compliance System on {datetime.now().strftime('%Y-%m-%d %H:%M')}",
                small_style
            ))

            # Build PDF
            doc.build(story)
            return filepath

        except Exception as e:
            print(f"[ReportGen] PDF generation error: {e}")
            return cls._generate_text_report(assessment)

    @classmethod
    def _generate_text_report(cls, assessment: Dict[str, Any]) -> Optional[str]:
        """
        Generate a plain text report as fallback when PDF generation fails.
        Returns filepath to the text report.
        """
        cls._ensure_reports_dir()

        try:
            filename = f"assessment_{assessment['id']}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
            filepath = os.path.join(cls.REPORTS_DIR, filename)

            lines = []
            lines.append("=" * 70)
            lines.append("COMPLIANCE ASSESSMENT REPORT")
            lines.append("=" * 70)
            lines.append(f"Assessment ID: {assessment['id']}")
            lines.append(f"Business: {assessment.get('business_name', 'N/A')}")
            lines.append(f"Sector: {assessment.get('sector', 'N/A')}")
            lines.append(f"Company Size: {assessment.get('company_size', 'N/A')}")
            lines.append(f"Date: {assessment.get('created_at', 'N/A')}")
            lines.append("")
            lines.append("-" * 70)
            lines.append(f"OVERALL COMPLIANCE SCORE: {assessment.get('score', 0)}/100")
            lines.append(f"Risk Level: {assessment.get('risk_level', 'Not Assessed')}")
            lines.append("-" * 70)
            lines.append("")

            # Law scores
            law_scores = assessment.get('law_scores', {})
            if law_scores:
                lines.append("REGULATORY FRAMEWORK BREAKDOWN")
                lines.append("-" * 40)
                for law, score in law_scores.items():
                    lines.append(f"{law}: {score}%")
                lines.append("")

            # Recommendations
            recommendations = assessment.get('recommendations', [])
            if recommendations:
                lines.append("PRIORITIZED RECOMMENDATIONS")
                lines.append("-" * 40)

                critical_items = [r for r in recommendations if r.get('priority') == 'Critical']
                if critical_items:
                    lines.append("\nCRITICAL ACTIONS (Immediate):")
                    for i, rec in enumerate(critical_items, 1):
                        lines.append(f"  {i}. {rec.get('title', 'Action Required')}")
                        lines.append(f"     {rec.get('description', '')}")

                high_items = [r for r in recommendations if r.get('priority') in ['High', 'Medium']]
                if high_items:
                    lines.append("\nHIGH PRIORITY ACTIONS:")
                    for i, rec in enumerate(high_items, 1):
                        lines.append(f"  {i}. {rec.get('title', 'Action Required')}")
                        lines.append(f"     {rec.get('description', '')}")
                lines.append("")

            # Business Profile
            lines.append("BUSINESS PROFILE")
            lines.append("-" * 40)
            regions = assessment.get('regions', [])
            lines.append(f"Regions of Operation: {', '.join(regions) if regions else 'Not specified'}")
            lines.append(f"Handles Personal Data: {assessment.get('handles_personal_data', 'N/A')}")
            lines.append(f"Data Subjects: {assessment.get('data_subjects', 'N/A')}")

            if assessment.get('notes'):
                lines.append("")
                lines.append("Additional Notes:")
                lines.append(assessment['notes'])

            # Disclaimer
            lines.append("")
            lines.append("=" * 70)
            lines.append("LEGAL DISCLAIMER")
            lines.append("This report is for informational purposes only and does not constitute legal advice.")
            lines.append("Consult a qualified attorney for specific legal guidance regarding your organization's")
            lines.append("compliance obligations.")
            lines.append("")
            lines.append(f"Generated by CyberShield Compliance System on {datetime.now().strftime('%Y-%m-%d %H:%M')}")
            lines.append("=" * 70)

            # Write file
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write("\n".join(lines))

            return filepath

        except Exception as e:
            print(f"[ReportGen] Text report generation error: {e}")
            return None

    @classmethod
    def generate_html_summary(cls, assessment: Dict[str, Any]) -> str:
        """
        Generate an HTML summary of the assessment for embedding in emails or web views.
        """
        score = assessment.get('score', 0)
        risk_level = assessment.get('risk_level', 'Not Assessed')
        risk_color = '#059669' if score >= 80 else '#d97706' if score >= 50 else '#dc2626'

        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <style>
                body {{ font-family: Arial, sans-serif; line-height: 1.6; color: #333; }}
                .container {{ max-width: 600px; margin: 0 auto; padding: 20px; }}
                .header {{ background: #0a1628; color: white; padding: 20px; text-align: center; }}
                .score {{ text-align: center; padding: 20px; background: #f8fafc; border-radius: 8px; margin: 20px 0; }}
                .score-value {{ font-size: 48px; font-weight: bold; color: {risk_color}; }}
                .recommendation {{ border-left: 4px solid #dc2626; padding: 10px; margin: 10px 0; background: #fef2f2; }}
                .recommendation.medium {{ border-left-color: #d97706; background: #fffbeb; }}
                .disclaimer {{ font-size: 12px; color: #666; margin-top: 30px; padding-top: 20px; border-top: 1px solid #ddd; }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <h1>Compliance Assessment Report</h1>
                    <p>Assessment #{assessment['id']} · {assessment.get('business_name', 'N/A')}</p>
                </div>
                
                <div class="score">
                    <div class="score-value">{score}/100</div>
                    <div><strong>{risk_level}</strong></div>
                    <div style="margin-top: 10px; color: #666;">Generated: {datetime.now().strftime('%Y-%m-%d %H:%M')}</div>
                </div>
        """

        # Recommendations
        recommendations = assessment.get('recommendations', [])
        if recommendations:
            html += "<h2>Key Recommendations</h2>"
            for rec in recommendations:
                priority_class = "critical" if rec.get('priority') == 'Critical' else "medium"
                html += f"""
                <div class="recommendation {priority_class}">
                    <strong>{rec.get('title', 'Action Required')}</strong><br>
                    {rec.get('description', '')}
                    <div style="margin-top: 5px; font-size: 12px; color: #666;">Priority: {rec.get('priority', 'Medium')} · {rec.get('law', 'General')}</div>
                </div>
                """

        html += f"""
                <div class="disclaimer">
                    <strong>Legal Disclaimer</strong><br>
                    This report is for informational purposes only and does not constitute legal advice.
                    Consult a qualified attorney for specific legal guidance.
                </div>
            </div>
        </body>
        </html>
        """
        return html

    @classmethod
    def get_report_path(cls, assessment_id: int) -> Optional[str]:
        """Get the path to the most recent report for an assessment."""
        cls._ensure_reports_dir()
        try:
            files = os.listdir(cls.REPORTS_DIR)
            pattern = f"assessment_{assessment_id}_"
            matching = [f for f in files if f.startswith(pattern)]
            if matching:
                matching.sort(reverse=True)
                return os.path.join(cls.REPORTS_DIR, matching[0])
        except Exception:
            pass
        return None