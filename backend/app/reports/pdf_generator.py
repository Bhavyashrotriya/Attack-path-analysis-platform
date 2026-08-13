import io
import datetime
from typing import Dict, Any, List
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle

class ThreatPathReportGenerator:
    @staticmethod
    def generate_pdf_report(data: Dict[str, Any]) -> bytes:
        """
        Generates a PDF security assessment report bytes.
        """
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=letter,
            rightMargin=36,
            leftMargin=36,
            topMargin=36,
            bottomMargin=36
        )

        styles = getSampleStyleSheet()
        
        # Custom cybersecurity styles
        title_style = ParagraphStyle(
            'ReportTitle',
            parent=styles['Heading1'],
            fontName='Helvetica-Bold',
            fontSize=22,
            leading=26,
            textColor=colors.HexColor('#0F172A'),
            spaceAfter=6
        )

        subtitle_style = ParagraphStyle(
            'ReportSubTitle',
            parent=styles['Normal'],
            fontName='Helvetica',
            fontSize=11,
            leading=14,
            textColor=colors.HexColor('#475569'),
            spaceAfter=15
        )

        h2_style = ParagraphStyle(
            'SectionH2',
            parent=styles['Heading2'],
            fontName='Helvetica-Bold',
            fontSize=14,
            leading=18,
            textColor=colors.HexColor('#1E293B'),
            spaceBefore=12,
            spaceAfter=8
        )

        body_style = ParagraphStyle(
            'ReportBody',
            parent=styles['BodyText'],
            fontName='Helvetica',
            fontSize=9,
            leading=13,
            textColor=colors.HexColor('#334155')
        )

        elements = []

        # Title Header
        elements.append(Paragraph("THREATPATH SECURITY ASSESSMENT & RISK PRIORITIZATION", title_style))
        elements.append(Paragraph(f"Generated on {datetime.datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')} | Confidential Security Report", subtitle_style))
        elements.append(HRFlowable(width="100%", thickness=2, color=colors.HexColor('#38BDF8'), spaceAfter=15))

        # Executive Summary Section
        elements.append(Paragraph("1. Executive Summary", h2_style))
        exec_summary_text = (
            f"ThreatPath evaluated the target organization's internal and external network topology. "
            f"The current overall environment ThreatPath Risk Score is <b>{data.get('overall_risk', 0.0)}/100</b> ({data.get('risk_level', 'High')} Risk). "
            f"Analysis identified {data.get('total_assets', 0)} total assets, {data.get('open_vulnerabilities', 0)} open vulnerabilities, "
            f"and {data.get('attack_paths_count', 0)} realistic multi-stage attack paths capable of compromising critical enterprise targets."
        )
        elements.append(Paragraph(exec_summary_text, body_style))
        elements.append(Spacer(1, 10))

        # Core Metrics Table
        metrics_data = [
            ["Metric Name", "Value", "Status / Severity"],
            ["Overall Environment Risk", f"{data.get('overall_risk', 0.0)} / 100", data.get('risk_level', 'High')],
            ["Total Enterprise Assets", str(data.get('total_assets', 0)), f"{data.get('critical_assets', 0)} Critical Assets"],
            ["Total Open Vulnerabilities", str(data.get('open_vulnerabilities', 0)), f"{data.get('critical_vulns', 0)} Critical Severity"],
            ["Enumerated Attack Paths", str(data.get('attack_paths_count', 0)), f"{data.get('high_risk_paths_count', 0)} High-Risk Paths"]
        ]
        
        metrics_table = Table(metrics_data, colWidths=[200, 150, 180])
        metrics_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#0F172A')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 9),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ('TOPPADDING', (0, 0), (-1, -1), 6),
            ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#F8FAFC')),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')),
        ]))
        elements.append(metrics_table)
        elements.append(Spacer(1, 15))

        # Top Attack Paths Section
        elements.append(Paragraph("2. Top Critical Attack Paths", h2_style))
        path_headers = [["Path ID", "Entry Point", "Target Asset", "Hops", "Risk Score", "Severity"]]
        paths = data.get('top_attack_paths', [])
        
        for p in paths[:6]:
            path_headers.append([
                p.get('path_id', 'AP-000'),
                p.get('entry_point_hostname', 'N/A'),
                p.get('target_hostname', 'N/A'),
                str(p.get('path_length', 0)),
                str(p.get('risk_score', 0.0)),
                p.get('severity', 'High')
            ])

        if len(path_headers) > 1:
            paths_table = Table(path_headers, colWidths=[60, 120, 140, 50, 80, 80])
            paths_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1E293B')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 8.5),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#CBD5E1')),
            ]))
            elements.append(paths_table)
        else:
            elements.append(Paragraph("No critical attack paths detected.", body_style))

        elements.append(Spacer(1, 15))

        # Priority Remediation Section
        elements.append(Paragraph("3. Recommended Remediation Order (What to Fix First)", h2_style))
        remediation_text = (
            "Rather than relying on static CVSS scores alone, ThreatPath prioritizes remediation based on path reachability "
            "and downstream impact on critical assets. Addressing the top items below delivers the maximum risk reduction ROI."
        )
        elements.append(Paragraph(remediation_text, body_style))
        elements.append(Spacer(1, 8))

        remed_headers = [["Priority", "CVE / Vuln", "Target Asset", "Risk Score", "Risk Reduction", "Action Required"]]
        remeds = data.get('top_remediations', [])
        for item in remeds[:5]:
            remed_headers.append([
                f"#{item.get('priority', 1)}",
                item.get('cve', 'N/A'),
                item.get('asset_hostname', 'N/A'),
                str(item.get('threatpath_risk_score', 0.0)),
                f"-{item.get('estimated_risk_reduction', 0.0)} pts",
                item.get('remediation', 'Apply security patch')[:35] + "..."
            ])

        if len(remed_headers) > 1:
            remed_table = Table(remed_headers, colWidths=[45, 85, 105, 65, 80, 150])
            remed_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#0284C7')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 8),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#BAE6FD')),
            ]))
            elements.append(remed_table)

        doc.build(elements)
        pdf_bytes = buffer.getvalue()
        buffer.close()
        return pdf_bytes
