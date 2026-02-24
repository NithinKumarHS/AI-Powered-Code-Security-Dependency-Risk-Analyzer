import json
from datetime import datetime
from pathlib import Path
from typing import Dict, List
import pandas as pd
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from ..utils.logger import logger
from ..utils.config import REPORTS_DIR, SEVERITY_LEVELS

class ReportGenerator:
    """Generate security reports in various formats"""
    
    def __init__(self):
        self.console = Console()
    
    def generate_report(self, scan_results: Dict, output_format: str = 'console') -> str:
        """Generate report in specified format"""
        if output_format == 'console':
            self._print_console_report(scan_results)
            return "Console output"
        elif output_format == 'json':
            return self._generate_json_report(scan_results)
        elif output_format == 'html':
            return self._generate_html_report(scan_results)
        elif output_format == 'excel':
            return self._generate_excel_report(scan_results)
        else:
            logger.error(f"Unsupported format: {output_format}")
            return None
    
    def _print_console_report(self, results: Dict):
        """Print formatted report to console"""
        self.console.print("\n")
        self.console.print(Panel.fit(
            "[bold cyan]🔒 Security Scan Report[/bold cyan]",
            border_style="cyan"
        ))
        
        summary_table = Table(title="📊 Scan Summary", show_header=True, header_style="bold magenta")
        summary_table.add_column("Metric", style="cyan")
        summary_table.add_column("Count", justify="right", style="green")
        
        summary_table.add_row("Total Dependencies", str(results['total_dependencies']))
        summary_table.add_row("Vulnerable Dependencies", str(len(results['vulnerable_dependencies'])))
        summary_table.add_row("Safe Dependencies", str(len(results['safe_dependencies'])))
        summary_table.add_row("Unknown Dependencies", str(len(results['unknown_dependencies'])))
        
        self.console.print(summary_table)
        self.console.print("\n")
        
        severity_table = Table(title="⚠️ Vulnerability Severity", show_header=True, header_style="bold red")
        severity_table.add_column("Severity", style="cyan")
        severity_table.add_column("Count", justify="right")
        
        for severity, count in results['severity_summary'].items():
            if count > 0:
                color = SEVERITY_LEVELS[severity]['color']
                severity_table.add_row(
                    f"[{color}]{severity}[/{color}]",
                    f"[{color}]{count}[/{color}]"
                )
        
        self.console.print(severity_table)
        self.console.print("\n")
        
        if results['vulnerable_dependencies']:
            self.console.print(Panel.fit(
                "[bold red]🚨 Vulnerable Dependencies Details[/bold red]",
                border_style="red"
            ))
            
            for dep in results['vulnerable_dependencies']:
                self._print_dependency_detail(dep)
        
        if results['unknown_dependencies']:
            self.console.print("\n")
            self.console.print(Panel.fit(
                "[bold yellow]❓ Dependencies with Incomplete Mapping[/bold yellow]",
                border_style="yellow"
            ))
            
            unknown_table = Table(show_header=True, header_style="bold yellow")
            unknown_table.add_column("Package Name")
            unknown_table.add_column("Version")
            unknown_table.add_column("Ecosystem")
            
            for dep in results['unknown_dependencies']:
                unknown_table.add_row(
                    dep['name'],
                    dep.get('version', 'N/A'),
                    dep.get('ecosystem', 'N/A')
                )
            
            self.console.print(unknown_table)
    
    def _print_dependency_detail(self, dep: Dict):
        """Print detailed vulnerability info for a dependency"""
        dep_name = f"{dep['name']} {dep.get('version', 'N/A')}"
        
        vuln_table = Table(
            title=f"📦 {dep_name}",
            show_header=True,
            header_style="bold white"
        )
        vuln_table.add_column("CVE ID", style="cyan", width=15)
        vuln_table.add_column("Severity", width=10)
        vuln_table.add_column("CVSS", justify="right", width=6)
        vuln_table.add_column("Description", width=60)
        
        for vuln in dep.get('vulnerabilities', []):
            severity = vuln['severity']
            color = SEVERITY_LEVELS.get(severity, {}).get('color', 'white')
            
            vuln_table.add_row(
                vuln['cve_id'],
                f"[{color}]{severity}[/{color}]",
                f"[{color}]{vuln.get('cvss_score', 'N/A')}[/{color}]",
                vuln['description'][:60] + '...' if len(vuln['description']) > 60 else vuln['description']
            )
        
        self.console.print(vuln_table)
        self.console.print("\n")
    
    def _generate_json_report(self, results: Dict) -> str:
        """Generate JSON report"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = REPORTS_DIR / f"security_report_{timestamp}.json"
        
        report_data = {
            'scan_date': datetime.now().isoformat(),
            'summary': {
                'total_dependencies': results['total_dependencies'],
                'vulnerable_count': len(results['vulnerable_dependencies']),
                'safe_count': len(results['safe_dependencies']),
                'unknown_count': len(results['unknown_dependencies']),
                'severity_breakdown': results['severity_summary']
            },
            'vulnerable_dependencies': results['vulnerable_dependencies'],
            'safe_dependencies': results['safe_dependencies'],
            'unknown_dependencies': results['unknown_dependencies']
        }
        
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(report_data, f, indent=2, ensure_ascii=False)
        
        logger.info(f"JSON report saved to: {filename}")
        return str(filename)
    
    def _generate_excel_report(self, results: Dict) -> str:
        """Generate Excel report"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = REPORTS_DIR / f"security_report_{timestamp}.xlsx"
        
        with pd.ExcelWriter(filename, engine='openpyxl') as writer:
            summary_df = pd.DataFrame([
                {'Metric': 'Total Dependencies', 'Count': results['total_dependencies']},
                {'Metric': 'Vulnerable', 'Count': len(results['vulnerable_dependencies'])},
                {'Metric': 'Safe', 'Count': len(results['safe_dependencies'])},
                {'Metric': 'Unknown', 'Count': len(results['unknown_dependencies'])},
            ])
            summary_df.to_excel(writer, sheet_name='Summary', index=False)
            
            vuln_rows = []
            for dep in results['vulnerable_dependencies']:
                for vuln in dep.get('vulnerabilities', []):
                    vuln_rows.append({
                        'Package': dep['name'],
                        'Version': dep.get('version', 'N/A'),
                        'Ecosystem': dep.get('ecosystem', 'N/A'),
                        'CVE ID': vuln['cve_id'],
                        'Severity': vuln['severity'],
                        'CVSS Score': vuln.get('cvss_score', 'N/A'),
                        'Description': vuln['description'],
                        'Published': vuln.get('published_date', 'N/A')
                    })
            
            if vuln_rows:
                vuln_df = pd.DataFrame(vuln_rows)
                vuln_df.to_excel(writer, sheet_name='Vulnerabilities', index=False)
        
        logger.info(f"Excel report saved to: {filename}")
        return str(filename)
    
    def _generate_html_report(self, results: Dict) -> str:
        """Generate HTML report"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = REPORTS_DIR / f"security_report_{timestamp}.html"
        
        html_content = self._build_html_template(results)
        
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        logger.info(f"HTML report saved to: {filename}")
        return str(filename)
    
    def _build_html_template(self, results: Dict) -> str:
        """Build HTML report template - Concise & Actionable"""
        
        # Calculate risk score as percentage (0-100)
        severity_weights = {'CRITICAL': 10, 'HIGH': 5, 'MEDIUM': 2, 'LOW': 1, 'NONE': 0}
        total_weighted_vulns = sum(
            results['severity_summary'].get(sev, 0) * weight 
            for sev, weight in severity_weights.items()
        )
        
        # Calculate max possible score
        total_vulns = sum(results['severity_summary'].values())
        max_possible_score = total_vulns * 10 if total_vulns > 0 else 1
        
        # Calculate percentage risk score (0-100)
        risk_score = int((total_weighted_vulns / max_possible_score) * 100) if max_possible_score > 0 else 0
        
        # Determine overall risk level
        if risk_score >= 70:
            risk_level = "CRITICAL"
            risk_color = "#dc2626"
        elif risk_score >= 50:
            risk_level = "HIGH"
            risk_color = "#ea580c"
        elif risk_score >= 30:
            risk_level = "MEDIUM"
            risk_color = "#f59e0b"
        elif risk_score > 0:
            risk_level = "LOW"
            risk_color = "#10b981"
        else:
            risk_level = "NONE"
            risk_color = "#3b82f6"
        
        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Scan Report - {datetime.now().strftime("%Y-%m-%d")}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; line-height: 1.5; background: #f8fafc; color: #1e293b; padding: 20px; }}
        .container {{ max-width: 1200px; margin: 0 auto; }}
        .header {{ background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%); color: white; padding: 30px; border-radius: 12px; margin-bottom: 24px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); }}
        .header h1 {{ font-size: 1.75rem; font-weight: 700; margin-bottom: 8px; }}
        .header .meta {{ opacity: 0.8; font-size: 0.9rem; }}
        .risk-card {{ background: white; border-radius: 12px; padding: 24px; margin-bottom: 24px; box-shadow: 0 2px 8px rgba(0,0,0,0.08); border-left: 6px solid {risk_color}; }}
        .risk-header {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; }}
        .risk-level {{ font-size: 2rem; font-weight: 700; color: {risk_color}; }}
        .risk-score {{ font-size: 3rem; font-weight: 800; color: {risk_color}; }}
        .risk-score-label {{ font-size: 1.2rem; color: #64748b; font-weight: 600; }}
        .summary-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 16px; margin-bottom: 24px; }}
        .stat-card {{ background: white; padding: 20px; border-radius: 10px; text-align: center; box-shadow: 0 2px 8px rgba(0,0,0,0.06); }}
        .stat-card .label {{ font-size: 0.75rem; text-transform: uppercase; color: #64748b; font-weight: 600; letter-spacing: 0.5px; margin-bottom: 8px; }}
        .stat-card .value {{ font-size: 2rem; font-weight: 700; line-height: 1; }}
        .stat-card.critical .value {{ color: #dc2626; }}
        .stat-card.high .value {{ color: #ea580c; }}
        .stat-card.medium .value {{ color: #f59e0b; }}
        .stat-card.low .value {{ color: #10b981; }}
        .stat-card.total .value {{ color: #3b82f6; }}
        .stat-card.safe .value {{ color: #10b981; }}
        .section-title {{ font-size: 1.25rem; font-weight: 700; margin: 32px 0 16px 0; color: #0f172a; }}
        .vuln-table {{ background: white; border-radius: 12px; overflow: hidden; box-shadow: 0 2px 8px rgba(0,0,0,0.08); margin-bottom: 24px; }}
        table {{ width: 100%; border-collapse: collapse; }}
        thead {{ background: #f1f5f9; }}
        th {{ padding: 16px; text-align: left; font-size: 0.75rem; text-transform: uppercase; font-weight: 600; color: #475569; letter-spacing: 0.5px; }}
        tbody tr {{ border-bottom: 1px solid #e2e8f0; transition: background 0.2s; }}
        tbody tr:hover {{ background: #f8fafc; }}
        tbody tr:last-child {{ border-bottom: none; }}
        td {{ padding: 16px; vertical-align: top; }}
        .package-name {{ font-weight: 700; color: #0f172a; font-size: 0.95rem; }}
        .package-version {{ font-size: 0.85rem; color: #64748b; margin-top: 2px; }}
        .severity-badge {{ display: inline-block; padding: 4px 12px; border-radius: 12px; font-size: 0.75rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.5px; }}
        .severity-badge.critical {{ background: #fee2e2; color: #dc2626; }}
        .severity-badge.high {{ background: #ffedd5; color: #ea580c; }}
        .severity-badge.medium {{ background: #fef3c7; color: #f59e0b; }}
        .severity-badge.low {{ background: #d1fae5; color: #10b981; }}
        .severity-badge.none {{ background: #f1f5f9; color: #64748b; }}
        .cve-count {{ font-size: 1.5rem; font-weight: 700; color: #0f172a; text-align: center; }}
        .cve-breakdown {{ font-size: 0.8rem; color: #64748b; margin-top: 4px; text-align: center; }}
        .action-required {{ padding: 8px 16px; border-radius: 6px; font-size: 0.85rem; font-weight: 600; }}
        .action-required.urgent {{ background: #fee2e2; color: #dc2626; }}
        .action-required.important {{ background: #ffedd5; color: #ea580c; }}
        .action-required.review {{ background: #fef3c7; color: #f59e0b; }}
        .action-required.monitor {{ background: #d1fae5; color: #10b981; }}
        .cve-details {{ display: none; margin-top: 12px; padding: 12px; background: #f8fafc; border-radius: 6px; font-size: 0.85rem; max-height: 400px; overflow-y: auto; }}
        .cve-item {{ padding: 12px; margin-bottom: 8px; background: white; border-left: 3px solid #e2e8f0; border-radius: 4px; }}
        .cve-item.critical {{ border-left-color: #dc2626; }}
        .cve-item.high {{ border-left-color: #ea580c; }}
        .cve-item.medium {{ border-left-color: #f59e0b; }}
        .cve-item.low {{ border-left-color: #10b981; }}
        .cve-item:last-child {{ margin-bottom: 0; }}
        .cve-id {{ font-weight: 700; color: #3b82f6; margin-right: 8px; font-size: 0.9rem; }}
        .cve-description {{ color: #475569; font-size: 0.85rem; margin-top: 6px; line-height: 1.5; }}
        .toggle-details {{ color: #3b82f6; cursor: pointer; font-size: 0.85rem; font-weight: 600; text-decoration: none; display: inline-block; margin-top: 8px; }}
        .toggle-details:hover {{ text-decoration: underline; }}
        .safe-list {{ background: white; border-radius: 12px; padding: 24px; box-shadow: 0 2px 8px rgba(0,0,0,0.06); margin-bottom: 24px; }}
        .safe-item {{ display: inline-block; padding: 8px 16px; margin: 4px; background: #d1fae5; color: #065f46; border-radius: 20px; font-size: 0.85rem; font-weight: 500; }}
        .footer {{ text-align: center; margin-top: 48px; padding: 24px; color: #64748b; font-size: 0.85rem; }}
        .no-vulnerabilities {{ background: white; padding: 48px; border-radius: 12px; text-align: center; box-shadow: 0 2px 8px rgba(0,0,0,0.06); }}
        .no-vulnerabilities .icon {{ font-size: 4rem; margin-bottom: 16px; }}
        .no-vulnerabilities h3 {{ color: #10b981; font-size: 1.5rem; margin-bottom: 8px; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔒 Security Scan Report</h1>
            <div class="meta">Generated on {datetime.now().strftime("%B %d, %Y at %I:%M %p")}</div>
        </div>
        
        <div class="risk-card">
            <div class="risk-header">
                <div>
                    <div style="font-size: 0.9rem; color: #64748b; margin-bottom: 4px;">OVERALL RISK LEVEL</div>
                    <div class="risk-level">{risk_level} RISK</div>
                </div>
                <div>
                    <div class="risk-score">{risk_score}<span class="risk-score-label">/100</span></div>
                </div>
            </div>
            <div style="font-size: 0.85rem; color: #64748b;">
                Risk Score is calculated based on vulnerability severity and count (0 = No Risk, 100 = Maximum Risk)
            </div>
        </div>
        
        <div class="summary-grid">
            <div class="stat-card total"><div class="label">Total</div><div class="value">{results['total_dependencies']}</div></div>
            <div class="stat-card critical"><div class="label">Critical</div><div class="value">{results['severity_summary'].get('CRITICAL', 0)}</div></div>
            <div class="stat-card high"><div class="label">High</div><div class="value">{results['severity_summary'].get('HIGH', 0)}</div></div>
            <div class="stat-card medium"><div class="label">Medium</div><div class="value">{results['severity_summary'].get('MEDIUM', 0)}</div></div>
            <div class="stat-card low"><div class="label">Low</div><div class="value">{results['severity_summary'].get('LOW', 0)}</div></div>
            <div class="stat-card safe"><div class="label">Safe</div><div class="value">{len(results['safe_dependencies'])}</div></div>
        </div>
        
        <h2 class="section-title">⚠️ Vulnerable Dependencies ({len(results['vulnerable_dependencies'])})</h2>
        {self._format_vulnerable_table(results['vulnerable_dependencies']) if results['vulnerable_dependencies'] else '<div class="no-vulnerabilities"><div class="icon">✅</div><h3>No Vulnerabilities Found</h3><p>All dependencies are secure!</p></div>'}
        {self._format_safe_dependencies(results['safe_dependencies']) if results['safe_dependencies'] else ''}
        
        <div class="footer">
            <p><strong>AI-Powered Security Analyzer</strong></p>
            <p>Scanned {results['total_dependencies']} dependencies • Found {len(results['vulnerable_dependencies'])} vulnerable packages</p>
        </div>
    </div>
    <script>
        function toggleDetails(id) {{
            const details = document.getElementById('details-' + id);
            const link = document.getElementById('toggle-' + id);
            if (details.style.display === 'none' || details.style.display === '') {{
                details.style.display = 'block';
                link.textContent = '▲ Hide CVE Details';
            }} else {{
                details.style.display = 'none';
                link.textContent = '▼ Show CVE Details';
            }}
        }}
    </script>
</body>
</html>
"""
        return html
    
    def _format_vulnerable_table(self, vulnerable_deps: List[Dict]) -> str:
        """Format vulnerable dependencies as concise table"""
        if not vulnerable_deps:
            return ''
        
        html = '<div class="vuln-table"><table><thead><tr>'
        html += '<th>Package</th><th style="text-align: center;">Vulnerabilities</th><th style="text-align: center;">Highest Severity</th><th>Action Required</th>'
        html += '</tr></thead><tbody>'
        
        for idx, dep in enumerate(vulnerable_deps):
            vulns = dep.get('vulnerabilities', [])
            vuln_count = len(vulns)
            
            severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'NONE': 4}
            sorted_vulns = sorted(vulns, key=lambda v: severity_order.get(v.get('severity', 'NONE'), 4))
            
            severity_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'NONE': 0}
            for v in vulns:
                severity = v.get('severity', 'NONE')
                if severity in severity_counts:
                    severity_counts[severity] += 1
                else:
                    severity_counts['NONE'] += 1
            
            if severity_counts['CRITICAL'] > 0:
                highest_severity, action, action_class = 'CRITICAL', 'URGENT: Update Immediately', 'urgent'
            elif severity_counts['HIGH'] > 0:
                highest_severity, action, action_class = 'HIGH', 'Update Required', 'important'
            elif severity_counts['MEDIUM'] > 0:
                highest_severity, action, action_class = 'MEDIUM', 'Review & Update', 'review'
            elif severity_counts['LOW'] > 0:
                highest_severity, action, action_class = 'LOW', 'Monitor', 'monitor'
            else:
                highest_severity, action, action_class = 'NONE', 'Review', 'review'
            
            breakdown_parts = [f"{severity_counts[sev]} {sev}" for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] if severity_counts[sev] > 0]
            breakdown = " • ".join(breakdown_parts) if breakdown_parts else f"{vuln_count} vulnerabilities"
            
            html += f'<tr><td><div class="package-name">{dep["name"]}</div><div class="package-version">v{dep.get("version", "N/A")}</div>'
            html += f'<a href="javascript:void(0)" class="toggle-details" id="toggle-{idx}" onclick="toggleDetails({idx})">▼ Show CVE Details</a>'
            html += f'<div class="cve-details" id="details-{idx}">'
            
            for v in sorted_vulns:
                sev = v.get("severity", "NONE")
                desc = v.get("description", "No description available")
                html += f'<div class="cve-item {sev.lower()}">'
                html += f'<div><span class="cve-id">{v["cve_id"]}</span><span class="severity-badge {sev.lower()}">{sev}</span> '
                html += f'<span style="color: #64748b;">CVSS: {v.get("cvss_score", "N/A")}</span></div>'
                html += f'<div class="cve-description">{desc[:200]}{"..." if len(desc) > 200 else ""}</div></div>'
            
            html += f'</div></td>'
            html += f'<td><div class="cve-count">{vuln_count}</div><div class="cve-breakdown">{breakdown}</div></td>'
            html += f'<td style="text-align: center;"><span class="severity-badge {highest_severity.lower()}">{highest_severity}</span></td>'
            html += f'<td><div class="action-required {action_class}">{action}</div></td></tr>'
        
        html += '</tbody></table></div>'
        return html
    
    def _format_safe_dependencies(self, safe_deps: List[Dict]) -> str:
        """Format safe dependencies list"""
        if not safe_deps:
            return ''
        html = f'<h2 class="section-title">✅ Safe Dependencies ({len(safe_deps)})</h2><div class="safe-list">'
        for dep in safe_deps:
            html += f'<span class="safe-item">{dep["name"]} v{dep.get("version", "N/A")}</span>'
        html += '</div>'
        return html
