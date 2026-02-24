import click
from pathlib import Path
from rich.console import Console
from ..core.dependency_extractor import DependencyExtractor
from ..core.vulnerability_scanner import VulnerabilityScanner
from ..core.report_generator import ReportGenerator
# from ..scanners.static_code_scanner import StaticCodeScanner
from src.scanners.enhanced_static_scanner import EnhancedStaticScanner as StaticCodeScanner
from ..utils.logger import logger

console = Console()

@click.group()
def cli():
    """AI-Powered Code Security & Dependency Risk Analyzer"""
    pass

@cli.command()
@click.argument('file_path', type=click.Path(exists=True))
@click.option('--format', '-f', default='console', 
              type=click.Choice(['console', 'json', 'html', 'excel']),
              help='Output format for the report')
def scan_dependencies(file_path, format):
    """Scan dependencies from a file (requirements.txt, package.json, etc.)"""
    console.print("[bold cyan]🔍 Starting dependency security scan...[/bold cyan]\n")
    
    # Extract dependencies
    extractor = DependencyExtractor()
    dependencies = extractor.extract_dependencies(file_path)
    
    if not dependencies:
        console.print("[bold red]No dependencies found or unsupported file format[/bold red]")
        return
    
    console.print(f"[green]✓ Extracted {len(dependencies)} dependencies[/green]\n")
    
    # Scan for vulnerabilities
    scanner = VulnerabilityScanner()
    results = scanner.scan_dependencies(dependencies)
    
    # Generate report
    report_gen = ReportGenerator()
    output_path = report_gen.generate_report(results, output_format=format)
    
    if format != 'console':
        console.print(f"\n[bold green]✓ Report saved to: {output_path}[/bold green]")

@cli.command()
@click.argument('file_path', type=click.Path(exists=True))
def scan_code(file_path):
    """Scan source code file for security vulnerabilities"""
    console.print("[bold cyan]🔍 Starting static code security scan...[/bold cyan]\n")
    
    scanner = StaticCodeScanner()
    path = Path(file_path)
    
    if path.is_file():
        vulnerabilities = scanner.scan_file(file_path)
    else:
        console.print("[bold yellow]Scanning directory...[/bold yellow]")
        vulnerabilities = scanner.scan_directory(file_path)
    
    # Display results
    if not vulnerabilities:
        console.print("[bold green]✓ No security issues detected![/bold green]")
        return
    
    if isinstance(vulnerabilities, dict):
        total_vulns = sum(len(vulns) for vulns in vulnerabilities.values())
        console.print(f"[bold red]⚠️  Found {total_vulns} potential security issues in {len(vulnerabilities)} files[/bold red]\n")
        
        for file, vulns in vulnerabilities.items():
            console.print(f"\n[bold]{file}[/bold]")
            for vuln in vulns:
                _print_code_vulnerability(vuln)
    else:
        console.print(f"[bold red]⚠️  Found {len(vulnerabilities)} potential security issues[/bold red]\n")
        for vuln in vulnerabilities:
            _print_code_vulnerability(vuln)

def _print_code_vulnerability(vuln: dict):
    """Print code vulnerability details"""
    severity_colors = {
        'CRITICAL': 'red',
        'HIGH': 'orange',
        'MEDIUM': 'yellow',
        'LOW': 'green'
    }
    color = severity_colors.get(vuln['severity'], 'white')
    
    console.print(f"  [{color}]● {vuln['type']}[/{color}] - Line {vuln['line']}")
    console.print(f"    Code: [dim]{vuln['code']}[/dim]")
    console.print(f"    Recommendation: {vuln['recommendation']}\n")

@cli.command()
@click.argument('file_path', type=click.Path(exists=True))
@click.option('--format', '-f', default='console',
              type=click.Choice(['console', 'json', 'html', 'excel']),
              help='Output format for the report')
@click.option('--scan-code', '-c', is_flag=True, help='Also scan source code')
def full_scan(file_path, format, scan_code):
    """Perform full security scan (dependencies + optional code scan)"""
    console.print("[bold cyan]🚀 Starting comprehensive security scan...[/bold cyan]\n")
    console.print("=" * 70 + "\n")
    
    # ===== PART 1: Dependency Scan =====
    console.print("[bold magenta]📦 DEPENDENCY SCAN[/bold magenta]\n")
    
    # Extract dependencies
    extractor = DependencyExtractor()
    dependencies = extractor.extract_dependencies(file_path)
    
    if not dependencies:
        console.print("[bold red]No dependencies found or unsupported file format[/bold red]")
        return
    
    console.print(f"[green]✓ Extracted {len(dependencies)} dependencies[/green]\n")
    
    # Scan for vulnerabilities
    scanner = VulnerabilityScanner()
    results = scanner.scan_dependencies(dependencies)
    
    # Generate report
    report_gen = ReportGenerator()
    output_path = report_gen.generate_report(results, output_format=format)
    
    if format != 'console':
        console.print(f"\n[bold green]✓ Dependency report saved to: {output_path}[/bold green]")
    
    # ===== PART 2: Code Scan (if requested) =====
    if scan_code:
        console.print("\n" + "=" * 70 + "\n")
        console.print("[bold magenta]🔍 CODE SECURITY SCAN[/bold magenta]\n")
        
        # Determine what to scan
        dep_file_path = Path(file_path)
        project_dir = dep_file_path.parent
        
        # Scan the project directory
        code_scanner = StaticCodeScanner()
        console.print(f"[yellow]Scanning code in: {project_dir}[/yellow]\n")
        
        vulnerabilities = code_scanner.scan_directory(str(project_dir))
        
        # Display code scan results
        if not vulnerabilities:
            console.print("[bold green]✓ No code security issues detected![/bold green]")
        else:
            total_vulns = sum(len(vulns) for vulns in vulnerabilities.values())
            console.print(f"[bold red]⚠️  Found {total_vulns} potential security issues in {len(vulnerabilities)} files[/bold red]\n")
            
            for file, vulns in vulnerabilities.items():
                console.print(f"\n[bold cyan]{file}[/bold cyan]")
                for vuln in vulns:
                    _print_code_vulnerability(vuln)
    
    # ===== FINAL SUMMARY =====
    console.print("\n" + "=" * 70 + "\n")
    console.print("[bold green]✅ Comprehensive scan complete![/bold green]")
    
    if format != 'console':
        console.print(f"[bold green]📄 Report saved to: {output_path}[/bold green]")

def main():
    cli()

if __name__ == '__main__':
    main()
