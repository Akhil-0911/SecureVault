
import os
import csv
import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import List, Dict, Optional, Any
from collections import defaultdict
import io

try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter, A4
    from reportlab.lib.units import inch
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
    from reportlab.platypus import (
        SimpleDocTemplate, Table, TableStyle, Paragraph, 
        Spacer, PageBreak, Image, KeepTogether
    )
    from reportlab.pdfgen import canvas
    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False
    print("Warning: reportlab not installed. PDF reports will not be available.")

try:
    from src.utils.logger import get_logger
except ImportError:
    from src.utils.logger import get_logger


class ReportGenerator:
    
    def __init__(self, config):
        self.config = config
        self.logger = get_logger(__name__)
        self.reports_dir = Path("reports")
        self.reports_dir.mkdir(exist_ok=True)
        
        # Report metadata
        self.company_name = config.get('company_name', 'SecyreVault DLP System')
        self.report_footer = config.get('report_footer', 'Confidential - For Authorized Use Only')
        
    # ==================== Main Export Methods ====================
    
    def export_monitoring_logs(self, 
                              logs: List[Dict], 
                              format: str = "pdf",
                              date_range: Optional[tuple] = None,
                              filters: Optional[Dict] = None) -> str:
        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"monitoring_logs_{timestamp}.{format}"
            filepath = self.reports_dir / filename
            
            # Apply filters if provided
            filtered_logs = self._filter_logs(logs, date_range, filters)
            
            if format.lower() == "pdf":
                if not REPORTLAB_AVAILABLE:
                    raise RuntimeError("reportlab not installed. Cannot generate PDF reports.")
                self._generate_monitoring_pdf(filtered_logs, filepath, date_range, filters)
            elif format.lower() == "csv":
                self._generate_monitoring_csv(filtered_logs, filepath)
            else:
                raise ValueError(f"Unsupported format: {format}. Use 'pdf' or 'csv'")
            
            self.logger.info(f"Generated monitoring logs report: {filepath}")
            return str(filepath)
            
        except Exception as e:
            self.logger.error(f"Error exporting monitoring logs: {str(e)}")
            raise
    
    def export_policy_enforcement_logs(self,
                                      enforcement_history: List[Dict],
                                      format: str = "pdf",
                                      date_range: Optional[tuple] = None) -> str:
        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"policy_enforcement_{timestamp}.{format}"
            filepath = self.reports_dir / filename
            
            # Filter by date range
            filtered_logs = enforcement_history
            if date_range:
                filtered_logs = self._filter_logs(enforcement_history, date_range, None)
            
            if format.lower() == "pdf":
                if not REPORTLAB_AVAILABLE:
                    raise RuntimeError("reportlab not installed. Cannot generate PDF reports.")
                self._generate_policy_enforcement_pdf(filtered_logs, filepath, date_range)
            elif format.lower() == "csv":
                self._generate_policy_enforcement_csv(filtered_logs, filepath)
            else:
                raise ValueError(f"Unsupported format: {format}")
            
            self.logger.info(f"Generated policy enforcement report: {filepath}")
            return str(filepath)
            
        except Exception as e:
            self.logger.error(f"Error exporting policy enforcement logs: {str(e)}")
            raise
    
    def export_behavioral_analysis_report(self,
                                         anomalies: List[Dict],
                                         risk_scores: Dict[str, tuple],
                                         format: str = "pdf") -> str:
        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"behavioral_analysis_{timestamp}.{format}"
            filepath = self.reports_dir / filename
            
            if format.lower() == "pdf":
                if not REPORTLAB_AVAILABLE:
                    raise RuntimeError("reportlab not installed. Cannot generate PDF reports.")
                self._generate_behavioral_pdf(anomalies, risk_scores, filepath)
            elif format.lower() == "csv":
                self._generate_behavioral_csv(anomalies, risk_scores, filepath)
            else:
                raise ValueError(f"Unsupported format: {format}")
            
            self.logger.info(f"Generated behavioral analysis report: {filepath}")
            return str(filepath)
            
        except Exception as e:
            self.logger.error(f"Error exporting behavioral analysis report: {str(e)}")
            raise
    
    def export_comprehensive_audit_report(self,
                                        data: Dict[str, Any],
                                        format: str = "pdf") -> str:
        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"comprehensive_audit_{timestamp}.{format}"
            filepath = self.reports_dir / filename
            
            if format.lower() == "pdf":
                if not REPORTLAB_AVAILABLE:
                    raise RuntimeError("reportlab not installed. Cannot generate PDF reports.")
                self._generate_comprehensive_pdf(data, filepath)
            elif format.lower() == "csv":
                # CSV will be multiple files in a zip
                self._generate_comprehensive_csv(data, filepath)
            else:
                raise ValueError(f"Unsupported format: {format}")
            
            self.logger.info(f"Generated comprehensive audit report: {filepath}")
            return str(filepath)
            
        except Exception as e:
            self.logger.error(f"Error exporting comprehensive audit report: {str(e)}")
            raise
    
    # ==================== PDF Generation Methods ====================
    
    def _generate_monitoring_pdf(self, logs: List[Dict], filepath: Path, 
                                date_range: Optional[tuple], filters: Optional[Dict]):
        doc = SimpleDocTemplate(
            str(filepath),
            pagesize=letter,
            rightMargin=0.5*inch,
            leftMargin=0.5*inch,
            topMargin=0.75*inch,
            bottomMargin=0.75*inch
        )
        
        elements = []
        styles = getSampleStyleSheet()
        
        # Custom styles
        title_style = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=24,
            textColor=colors.HexColor('#1a5490'),
            spaceAfter=30,
            alignment=TA_CENTER
        )
        
        # Title
        elements.append(Paragraph(f"{self.company_name}", title_style))
        elements.append(Paragraph("Monitoring Logs Report", styles['Heading1']))
        elements.append(Spacer(1, 0.2*inch))
        
        # Report metadata
        metadata = [
            ["Report Generated:", datetime.now().strftime("%Y-%m-%d %H:%M:%S")],
            ["Total Entries:", str(len(logs))],
        ]
        
        if date_range:
            start, end = date_range
            metadata.append(["Date Range:", f"{start.strftime('%Y-%m-%d')} to {end.strftime('%Y-%m-%d')}"])
        
        if filters:
            metadata.append(["Filters Applied:", ", ".join(f"{k}={v}" for k, v in filters.items())])
        
        meta_table = Table(metadata, colWidths=[2*inch, 4*inch])
        meta_table.setStyle(TableStyle([
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
        ]))
        elements.append(meta_table)
        elements.append(Spacer(1, 0.3*inch))
        
        # Logs table
        if logs:
            elements.append(Paragraph("Monitoring Events", styles['Heading2']))
            elements.append(Spacer(1, 0.1*inch))
            
            # Table headers
            data = [["Timestamp", "Event Type", "User", "File/Resource", "Action", "Status"]]
            
            # Table rows
            for log in logs[:1000]:  # Limit to 1000 entries for PDF
                data.append([
                    Paragraph(log.get('timestamp', '')[:19], styles['Normal']),
                    Paragraph(log.get('event_type', 'N/A'), styles['Normal']),
                    Paragraph(log.get('user', 'Unknown')[:20], styles['Normal']),
                    Paragraph(log.get('resource', 'N/A')[:30], styles['Normal']),
                    Paragraph(log.get('action', 'N/A'), styles['Normal']),
                    Paragraph(log.get('status', 'N/A'), styles['Normal']),
                ])
            
            table = Table(data, colWidths=[1.3*inch, 1*inch, 1*inch, 1.5*inch, 0.8*inch, 0.9*inch])
            table.setStyle(TableStyle([
                # Header style
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1a5490')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, 0), 9),
                ('BOTTOMPADDING', (0, 0), (-1, 0), 8),
                # Data style
                ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                ('TEXTCOLOR', (0, 1), (-1, -1), colors.black),
                ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
                ('FONTSIZE', (0, 1), (-1, -1), 8),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.lightgrey]),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ]))
            elements.append(table)
            
            if len(logs) > 1000:
                elements.append(Spacer(1, 0.2*inch))
                elements.append(Paragraph(
                    f"Note: Showing first 1000 of {len(logs)} total entries. "
                    "Export to CSV for complete dataset.",
                    styles['Normal']
                ))
        else:
            elements.append(Paragraph("No monitoring events found.", styles['Normal']))
        
        # Footer
        elements.append(Spacer(1, 0.5*inch))
        elements.append(Paragraph(self.report_footer, styles['Normal']))
        
        # Build PDF
        doc.build(elements, onFirstPage=self._add_page_number, onLaterPages=self._add_page_number)
    
    def _generate_policy_enforcement_pdf(self, logs: List[Dict], filepath: Path, 
                                        date_range: Optional[tuple]):
        doc = SimpleDocTemplate(str(filepath), pagesize=letter,
                              rightMargin=0.5*inch, leftMargin=0.5*inch,
                              topMargin=0.75*inch, bottomMargin=0.75*inch)
        
        elements = []
        styles = getSampleStyleSheet()
        
        # Title
        title_style = ParagraphStyle('CustomTitle', parent=styles['Heading1'],
                                     fontSize=24, textColor=colors.HexColor('#1a5490'),
                                     spaceAfter=30, alignment=TA_CENTER)
        
        elements.append(Paragraph(f"{self.company_name}", title_style))
        elements.append(Paragraph("Policy Enforcement Report", styles['Heading1']))
        elements.append(Spacer(1, 0.2*inch))
        
        # Statistics
        stats = self._calculate_enforcement_statistics(logs)
        
        elements.append(Paragraph("Summary Statistics", styles['Heading2']))
        stats_data = [
            ["Total Enforcements:", str(stats['total'])],
            ["Blocked Actions:", str(stats['blocked'])],
            ["Quarantined Files:", str(stats['quarantined'])],
            ["Approval Requests:", str(stats['approvals'])],
            ["Alerts Generated:", str(stats['alerts'])],
        ]
        
        stats_table = Table(stats_data, colWidths=[2.5*inch, 2*inch])
        stats_table.setStyle(TableStyle([
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 11),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
        ]))
        elements.append(stats_table)
        elements.append(Spacer(1, 0.3*inch))
        
        # Policy breakdown
        elements.append(Paragraph("Policy Breakdown", styles['Heading2']))
        elements.append(Spacer(1, 0.1*inch))
        
        policy_data = [["Policy Name", "Triggered", "Blocked", "Actions"]]
        for policy_name, count in stats['by_policy'].items():
            policy_data.append([
                Paragraph(policy_name, styles['Normal']),
                str(count),
                str(stats['blocked_by_policy'].get(policy_name, 0)),
                ", ".join(stats['actions_by_policy'].get(policy_name, []))[:30]
            ])
        
        policy_table = Table(policy_data, colWidths=[2.5*inch, 1*inch, 1*inch, 2*inch])
        policy_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1a5490')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 10),
            ('BACKGROUND', (0, 1), (-1, -1), colors.white),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.lightgrey]),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
        ]))
        elements.append(policy_table)
        
        # Detailed logs
        elements.append(PageBreak())
        elements.append(Paragraph("Detailed Enforcement Logs", styles['Heading2']))
        elements.append(Spacer(1, 0.1*inch))
        
        log_data = [["Timestamp", "Policy", "User", "Actions Taken", "Blocked"]]
        for log in logs[:500]:  # Limit for PDF
            log_data.append([
                Paragraph(log.get('timestamp', '')[:19], styles['Normal']),
                Paragraph(log.get('policy_name', 'N/A')[:25], styles['Normal']),
                Paragraph(log.get('context', {}).get('user', 'N/A')[:15], styles['Normal']),
                Paragraph(", ".join(log.get('actions_taken', []))[:30], styles['Normal']),
                "Yes" if log.get('blocked') else "No"
            ])
        
        log_table = Table(log_data, colWidths=[1.3*inch, 1.8*inch, 1.2*inch, 1.8*inch, 0.6*inch])
        log_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1a5490')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 9),
            ('FONTSIZE', (0, 1), (-1, -1), 8),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.lightgrey]),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        elements.append(log_table)
        
        # Footer
        elements.append(Spacer(1, 0.5*inch))
        elements.append(Paragraph(self.report_footer, styles['Normal']))
        
        doc.build(elements, onFirstPage=self._add_page_number, onLaterPages=self._add_page_number)
    
    def _generate_behavioral_pdf(self, anomalies: List[Dict], risk_scores: Dict, filepath: Path):
        doc = SimpleDocTemplate(str(filepath), pagesize=letter,
                              rightMargin=0.5*inch, leftMargin=0.5*inch,
                              topMargin=0.75*inch, bottomMargin=0.75*inch)
        
        elements = []
        styles = getSampleStyleSheet()
        
        # Title
        title_style = ParagraphStyle('CustomTitle', parent=styles['Heading1'],
                                     fontSize=24, textColor=colors.HexColor('#1a5490'),
                                     spaceAfter=30, alignment=TA_CENTER)
        
        elements.append(Paragraph(f"{self.company_name}", title_style))
        elements.append(Paragraph("Behavioral Analysis Report", styles['Heading1']))
        elements.append(Spacer(1, 0.2*inch))
        
        # Risk Score Summary
        elements.append(Paragraph("User Risk Scores", styles['Heading2']))
        elements.append(Spacer(1, 0.1*inch))
        
        risk_data = [["User", "Risk Score", "Risk Level", "Status"]]
        for user, (score, level) in sorted(risk_scores.items(), key=lambda x: x[1][0], reverse=True):
            color_map = {
                'CRITICAL': colors.red,
                'HIGH': colors.orange,
                'MEDIUM': colors.yellow,
                'LOW': colors.green
            }
            risk_data.append([
                user,
                str(score),
                level,
                "⚠️" if level in ['CRITICAL', 'HIGH'] else "✓"
            ])
        
        risk_table = Table(risk_data, colWidths=[2*inch, 1.5*inch, 1.5*inch, 1*inch])
        risk_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1a5490')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 10),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.lightgrey]),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
        ]))
        elements.append(risk_table)
        
        # Anomalies
        elements.append(Spacer(1, 0.3*inch))
        elements.append(Paragraph("Detected Anomalies", styles['Heading2']))
        elements.append(Spacer(1, 0.1*inch))
        
        anomaly_data = [["Timestamp", "User", "Anomaly Type", "Severity", "Details"]]
        for anomaly in anomalies[:100]:
            anomaly_data.append([
                Paragraph(anomaly.get('timestamp', '')[:19], styles['Normal']),
                Paragraph(anomaly.get('user', 'N/A'), styles['Normal']),
                Paragraph(anomaly.get('anomaly_type', 'N/A'), styles['Normal']),
                anomaly.get('severity', 'N/A'),
                Paragraph(anomaly.get('description', 'N/A')[:40], styles['Normal']),
            ])
        
        anomaly_table = Table(anomaly_data, colWidths=[1.2*inch, 1*inch, 1.5*inch, 0.8*inch, 2*inch])
        anomaly_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1a5490')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 9),
            ('FONTSIZE', (0, 1), (-1, -1), 8),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.lightgrey]),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ]))
        elements.append(anomaly_table)
        
        # Footer
        elements.append(Spacer(1, 0.5*inch))
        elements.append(Paragraph(self.report_footer, styles['Normal']))
        
        doc.build(elements, onFirstPage=self._add_page_number, onLaterPages=self._add_page_number)

    
    def _generate_comprehensive_pdf(self, data: Dict[str, Any], filepath: Path):
        doc = SimpleDocTemplate(str(filepath), pagesize=letter,
                              rightMargin=0.5*inch, leftMargin=0.5*inch,
                              topMargin=0.75*inch, bottomMargin=0.75*inch)
        
        elements = []
        styles = getSampleStyleSheet()
        
        # Title
        title_style = ParagraphStyle('CustomTitle', parent=styles['Heading1'],
                                     fontSize=26, textColor=colors.HexColor('#1a5490'),
                                     spaceAfter=30, alignment=TA_CENTER)
        
        elements.append(Paragraph(f"{self.company_name}", title_style))
        elements.append(Paragraph("Comprehensive Audit Report", styles['Heading1']))
        elements.append(Spacer(1, 0.3*inch))
        
        # Executive Summary
        elements.append(Paragraph("Executive Summary", styles['Heading2']))
        summary_data = [
            ["Report Period:", data.get('period', 'N/A')],
            ["Total Events:", str(len(data.get('monitoring_logs', [])))],
            ["Policies Enforced:", str(len(data.get('policy_enforcement', [])))],
            ["Anomalies Detected:", str(len(data.get('behavioral_anomalies', [])))],
            ["Patterns Detected:", str(len(data.get('pattern_detections', [])))],
        ]
        
        summary_table = Table(summary_data, colWidths=[2.5*inch, 3*inch])
        summary_table.setStyle(TableStyle([
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 11),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
        ]))
        elements.append(summary_table)
        
        # Add sub-sections for each data type
        sections = [
            ('Monitoring Overview', data.get('monitoring_logs', [])[:20], 
             ['Timestamp', 'Event', 'User', 'Status']),
            ('Policy Enforcement', data.get('policy_enforcement', [])[:20],
             ['Time', 'Policy', 'Action', 'Blocked']),
            ('Behavioral Anomalies', data.get('behavioral_anomalies', [])[:20],
             ['Time', 'User', 'Type', 'Severity']),
        ]
        
        for section_title, section_data, headers in sections:
            elements.append(PageBreak())
            elements.append(Paragraph(section_title, styles['Heading2']))
            elements.append(Spacer(1, 0.1*inch))
            
            if section_data:
                # Create simplified table for each section
                table_data = [headers]
                for item in section_data:
                    # Customize based on data type
                    if 'timestamp' in item:
                        row = [str(item.get(h.lower(), 'N/A'))[:20] for h in headers]
                        table_data.append(row)
                
                table = Table(table_data)
                table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1a5490')),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                    ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, 0), 9),
                    ('FONTSIZE', (0, 1), (-1, -1), 8),
                    ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.lightgrey]),
                    ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
                ]))
                elements.append(table)
        
        # Footer
        elements.append(Spacer(1, 0.5*inch))
        elements.append(Paragraph(self.report_footer, styles['Normal']))
        
        doc.build(elements, onFirstPage=self._add_page_number, onLaterPages=self._add_page_number)
    
    # ==================== CSV Generation Methods ====================
    
    def _generate_monitoring_csv(self, logs: List[Dict], filepath: Path):
        with open(filepath, 'w', newline='', encoding='utf-8') as f:
            if not logs:
                f.write("No monitoring logs to export\n")
                return
            
            # Determine all possible fields
            all_fields = set()
            for log in logs:
                all_fields.update(log.keys())
            
            fieldnames = sorted(all_fields)
            
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(logs)
        
        self.logger.info(f"Exported {len(logs)} monitoring logs to CSV")
    
    def _generate_policy_enforcement_csv(self, logs: List[Dict], filepath: Path):
        with open(filepath, 'w', newline='', encoding='utf-8') as f:
            if not logs:
                f.write("No policy enforcement logs to export\n")
                return
            
            fieldnames = [
                'timestamp', 'policy_name', 'user', 'department', 
                'actions_taken', 'blocked', 'requires_approval', 
                'file_path', 'action', 'result'
            ]
            
            writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction='ignore')
            writer.writeheader()
            
            for log in logs:
                # Flatten nested structures
                row = {
                    'timestamp': log.get('timestamp', ''),
                    'policy_name': log.get('policy_name', ''),
                    'user': log.get('context', {}).get('user', ''),
                    'department': log.get('department', ''),
                    'actions_taken': ', '.join(log.get('actions_taken', [])),
                    'blocked': log.get('blocked', False),
                    'requires_approval': log.get('requires_approval', False),
                    'file_path': log.get('context', {}).get('file_path', ''),
                    'action': log.get('context', {}).get('action', ''),
                    'result': 'BLOCKED' if log.get('blocked') else 'ALLOWED'
                }
                writer.writerow(row)
        
        self.logger.info(f"Exported {len(logs)} policy enforcement logs to CSV")
    
    def _generate_behavioral_csv(self, anomalies: List[Dict], risk_scores: Dict, filepath: Path):
        with open(filepath, 'w', newline='', encoding='utf-8') as f:
            # Write risk scores section
            f.write("USER RISK SCORES\n")
            f.write("User,Risk Score,Risk Level\n")
            
            # Handle different risk_scores formats
            for user, score_data in sorted(risk_scores.items(), key=lambda x: self._get_score_value(x[1]), reverse=True):
                if isinstance(score_data, dict):
                    score = score_data.get('overall_score', 0)
                    level = self._calculate_risk_level(score)
                elif isinstance(score_data, tuple):
                    score, level = score_data
                else:
                    score = score_data
                    level = self._calculate_risk_level(score)
                
                f.write(f"{user},{score},{level}\n")
            
            f.write("\n\nDETECTED ANOMALIES\n")
            
            if anomalies:
                fieldnames = [
                    'timestamp', 'user', 'anomaly_type', 'severity', 
                    'description', 'evidence_count', 'threshold_exceeded', 'confidence'
                ]
                
                writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction='ignore')
                writer.writeheader()
                writer.writerows(anomalies)
        
        self.logger.info(f"Exported {len(anomalies)} anomalies and {len(risk_scores)} user risk scores to CSV")
    
    def _get_score_value(self, score_data):
        if isinstance(score_data, dict):
            return score_data.get('overall_score', 0)
        elif isinstance(score_data, tuple):
            return score_data[0]
        else:
            return score_data
    
    def _calculate_risk_level(self, score):
        if score >= 80:
            return 'CRITICAL'
        elif score >= 60:
            return 'HIGH'
        elif score >= 40:
            return 'MEDIUM'
        else:
            return 'LOW'
    
    def _generate_comprehensive_csv(self, data: Dict[str, Any], filepath: Path):
        import zipfile
        
        # Create temporary directory for CSV files
        temp_dir = self.reports_dir / "temp_csv"
        temp_dir.mkdir(exist_ok=True)
        
        csv_files = []
        
        try:
            # Generate individual CSV files
            if 'monitoring_logs' in data and data['monitoring_logs']:
                csv_path = temp_dir / "monitoring_logs.csv"
                self._generate_monitoring_csv(data['monitoring_logs'], csv_path)
                csv_files.append(csv_path)
            
            if 'policy_enforcement' in data and data['policy_enforcement']:
                csv_path = temp_dir / "policy_enforcement.csv"
                self._generate_policy_enforcement_csv(data['policy_enforcement'], csv_path)
                csv_files.append(csv_path)
            
            if 'behavioral_anomalies' in data:
                csv_path = temp_dir / "behavioral_analysis.csv"
                self._generate_behavioral_csv(
                    data.get('behavioral_anomalies', []),
                    data.get('risk_scores', {}),
                    csv_path
                )
                csv_files.append(csv_path)
            
            # Create summary CSV
            summary_path = temp_dir / "summary.csv"
            with open(summary_path, 'w', newline='', encoding='utf-8') as f:
                f.write("COMPREHENSIVE AUDIT REPORT SUMMARY\n\n")
                f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"Report Period: {data.get('period', 'N/A')}\n\n")
                f.write("Metric,Count\n")
                f.write(f"Total Events,{len(data.get('monitoring_logs', []))}\n")
                f.write(f"Policy Enforcements,{len(data.get('policy_enforcement', []))}\n")
                f.write(f"Anomalies Detected,{len(data.get('behavioral_anomalies', []))}\n")
                f.write(f"Pattern Detections,{len(data.get('pattern_detections', []))}\n")
            csv_files.append(summary_path)
            
            # Create ZIP file with all CSVs
            zip_path = str(filepath).replace('.csv', '.zip')
            with zipfile.ZipFile(zip_path, 'w', zipfile.ZIP_DEFLATED) as zipf:
                for csv_file in csv_files:
                    zipf.write(csv_file, csv_file.name)
            
            self.logger.info(f"Created comprehensive CSV report archive: {zip_path}")
            
        finally:
            # Cleanup temporary files
            import shutil
            if temp_dir.exists():
                shutil.rmtree(temp_dir)
    
    # ==================== Utility Methods ====================
    
    def _filter_logs(self, logs: List[Dict], 
                    date_range: Optional[tuple], 
                    filters: Optional[Dict]) -> List[Dict]:
        filtered = logs
        
        # Apply date range filter
        if date_range:
            start_str = date_range.get('start') if isinstance(date_range, dict) else date_range[0]
            end_str = date_range.get('end') if isinstance(date_range, dict) else date_range[1]
            
            # Parse dates
            start_date = datetime.fromisoformat(start_str) if isinstance(start_str, str) else start_str
            end_date = datetime.fromisoformat(end_str) if isinstance(end_str, str) else end_str
            
            filtered = []
            for log in logs:
                timestamp_str = log.get('timestamp', '')
                if timestamp_str:
                    try:
                        log_date = datetime.fromisoformat(timestamp_str)
                        if start_date <= log_date <= end_date:
                            filtered.append(log)
                    except:
                        pass
        
        # Apply other filters
        if filters:
            for key, value in filters.items():
                filtered = [log for log in filtered if log.get(key) == value]
        
        return filtered
    
    def _calculate_enforcement_statistics(self, logs: List[Dict]) -> Dict:
        stats = {
            'total': len(logs),
            'blocked': 0,
            'quarantined': 0,
            'approvals': 0,
            'alerts': 0,
            'by_policy': defaultdict(int),
            'blocked_by_policy': defaultdict(int),
            'actions_by_policy': defaultdict(set)
        }
        
        for log in logs:
            if log.get('blocked'):
                stats['blocked'] += 1
            
            actions = log.get('actions_taken', [])
            if 'quarantined' in actions:
                stats['quarantined'] += 1
            if 'approval_required' in actions:
                stats['approvals'] += 1
            if 'alert' in actions:
                stats['alerts'] += 1
            
            policy_name = log.get('policy_name', 'Unknown')
            stats['by_policy'][policy_name] += 1
            
            if log.get('blocked'):
                stats['blocked_by_policy'][policy_name] += 1
            
            for action in actions:
                stats['actions_by_policy'][policy_name].add(action)
        
        # Convert sets to lists for JSON serialization
        stats['actions_by_policy'] = {k: list(v) for k, v in stats['actions_by_policy'].items()}
        
        return stats
    
    def _add_page_number(self, canvas_obj, doc):
        page_num = canvas_obj.getPageNumber()
        text = f"Page {page_num}"
        canvas_obj.setFont('Helvetica', 9)
        canvas_obj.drawRightString(
            doc.pagesize[0] - 0.5*inch,
            0.5*inch,
            text
        )
    
    
    # ==================== Legacy Methods (for compatibility) ====================
    
    def generate_incident_report(self, incidents: List[Dict], format: str = "pdf") -> str:
        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"incident_report_{timestamp}.{format}"
            filepath = self.reports_dir / filename

            if format == "pdf":
                if not REPORTLAB_AVAILABLE:
                    raise RuntimeError("reportlab not installed")
                self._generate_pdf_report(incidents, filepath)
            elif format == "csv":
                self._generate_csv_report(incidents, filepath)
            else:
                raise ValueError(f"Unsupported format: {format}")

            self.logger.info(f"Generated incident report: {filepath}")
            return str(filepath)

        except Exception as e:
            self.logger.error(f"Error generating incident report: {str(e)}")
            return None

    def _generate_pdf_report(self, incidents: List[Dict], filepath: Path):
        try:
            doc = SimpleDocTemplate(str(filepath), pagesize=letter)
            styles = getSampleStyleSheet()
            elements = []

            # Add title
            title = Paragraph("SecureVault Incident Report", styles['Title'])
            elements.append(title)
            elements.append(Paragraph(f"Generated: {datetime.now()}", styles['Normal']))
            elements.append(Paragraph("<br/><br/>", styles['Normal']))

            # Add incidents table
            if incidents:
                data = [["Time", "Type", "Severity", "Description", "Status"]]
                for incident in incidents:
                    data.append([
                        incident.get('time', ''),
                        incident.get('type', ''),
                        incident.get('severity', ''),
                        incident.get('description', ''),
                        incident.get('status', '')
                    ])

                table = Table(data)
                table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                    ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, 0), 14),
                    ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                    ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                    ('TEXTCOLOR', (0, 1), (-1, -1), colors.black),
                    ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
                    ('FONTSIZE', (0, 1), (-1, -1), 12),
                    ('GRID', (0, 0), (-1, -1), 1, colors.black)
                ]))
                elements.append(table)
            else:
                elements.append(Paragraph("No incidents to report", styles['Normal']))

            # Build PDF
            doc.build(elements)

        except Exception as e:
            self.logger.error(f"Error generating PDF report: {str(e)}")
            raise

    def _generate_csv_report(self, incidents: List[Dict], filepath: Path):
        try:
            with open(filepath, 'w', newline='') as f:
                writer = csv.DictWriter(f, fieldnames=[
                    'time', 'type', 'severity', 'description', 'status'
                ])
                writer.writeheader()
                writer.writerows(incidents)

        except Exception as e:
            self.logger.error(f"Error generating CSV report: {str(e)}")
            raise

    def generate_risk_report(self, risk_data: Dict, format: str = "pdf") -> str:
        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"risk_report_{timestamp}.{format}"
            filepath = self.reports_dir / filename

            if format == "pdf":
                if not REPORTLAB_AVAILABLE:
                    raise RuntimeError("reportlab not installed")
                self._generate_risk_pdf_report(risk_data, filepath)
            elif format == "csv":
                self._generate_risk_csv_report(risk_data, filepath)
            else:
                raise ValueError(f"Unsupported format: {format}")

            self.logger.info(f"Generated risk report: {filepath}")
            return str(filepath)

        except Exception as e:
            self.logger.error(f"Error generating risk report: {str(e)}")
            return None

    def _generate_risk_pdf_report(self, risk_data: Dict, filepath: Path):
        try:
            doc = SimpleDocTemplate(str(filepath), pagesize=letter)
            styles = getSampleStyleSheet()
            elements = []

            # Add title
            title = Paragraph("SecureVault Risk Assessment Report", styles['Title'])
            elements.append(title)
            elements.append(Paragraph(f"Generated: {datetime.now()}", styles['Normal']))
            elements.append(Paragraph("<br/><br/>", styles['Normal']))

            # Add risk summary
            elements.append(Paragraph("Risk Summary", styles['Heading1']))
            elements.append(Paragraph(f"Overall Risk Score: {risk_data.get('overall_score', 'N/A')}", styles['Normal']))
            elements.append(Paragraph("<br/>", styles['Normal']))

            # Add risk categories
            if 'categories' in risk_data:
                elements.append(Paragraph("Risk Categories", styles['Heading2']))
                data = [["Category", "Score", "Status"]]
                for category in risk_data['categories']:
                    data.append([
                        category.get('name', ''),
                        category.get('score', ''),
                        category.get('status', '')
                    ])

                table = Table(data)
                table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                    ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, 0), 14),
                    ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                    ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                    ('TEXTCOLOR', (0, 1), (-1, -1), colors.black),
                    ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
                    ('FONTSIZE', (0, 1), (-1, -1), 12),
                    ('GRID', (0, 0), (-1, -1), 1, colors.black)
                ]))
                elements.append(table)

            # Add recommendations
            if 'recommendations' in risk_data:
                elements.append(Paragraph("<br/>Recommendations", styles['Heading2']))
                for rec in risk_data['recommendations']:
                    elements.append(Paragraph(f"• {rec}", styles['Normal']))

            # Build PDF
            doc.build(elements)

        except Exception as e:
            self.logger.error(f"Error generating risk PDF report: {str(e)}")
            raise

    def _generate_risk_csv_report(self, risk_data: Dict, filepath: Path):
        try:
            with open(filepath, 'w', newline='') as f:
                # Write overall score
                f.write(f"Overall Risk Score,{risk_data.get('overall_score', 'N/A')}\n\n")
                
                # Write categories
                f.write("Category,Score,Status\n")
                for category in risk_data.get('categories', []):
                    f.write(f"{category.get('name', '')},{category.get('score', '')},{category.get('status', '')}\n")
                
                # Write recommendations
                f.write("\nRecommendations\n")
                for rec in risk_data.get('recommendations', []):
                    f.write(f"{rec}\n")

        except Exception as e:
            self.logger.error(f"Error generating risk CSV report: {str(e)}")
            raise
 
