"""
Utility functions for Flask API
Uses your existing core modules directly with progress streaming support
"""

import json
import os
import csv
import tempfile
import time
from typing import Dict, List
from pathlib import Path

# Updated allowed extensions for all file types
ALLOWED_EXTENSIONS = {
    # Dependency files
    'txt', 'json', 'xml', 'toml', 'lock', 'gradle',
    # Code files
    'py', 'js', 'jsx', 'ts', 'tsx', 'java', 'php', 'go', 'rb', 'cpp', 'c', 'cs'
}

def allowed_file(filename: str) -> bool:
    """Check if file extension is allowed"""
    if not filename or '.' not in filename:
        return False
    ext = filename.rsplit('.', 1)[1].lower()
    return ext in ALLOWED_EXTENSIONS


def find_dependency_files(directory: str) -> List[str]:
    """Find all dependency files in a directory"""
    dependency_files = []
    path = Path(directory)
    
    # Common dependency file patterns
    patterns = [
        'requirements.txt',
        'requirements*.txt',
        'package.json',
        'package-lock.json',
        'pom.xml',
        'Gemfile',
        'Gemfile.lock',
        'Cargo.toml',
        'Cargo.lock',
        'go.mod',
        'go.sum'
    ]
    
    if path.is_file():
        return [str(path)]
    
    # Search for dependency files
    for pattern in patterns:
        for file in path.rglob(pattern):
            if file.is_file():
                dependency_files.append(str(file))
    
    return dependency_files


def find_code_files(directory: str) -> List[str]:
    """Find all code files in a directory"""
    code_files = []
    path = Path(directory)
    
    # Supported code file extensions
    code_extensions = ['.py', '.js', '.jsx', '.ts', '.tsx', '.java', '.php', '.go', '.rb', '.cpp', '.c', '.cs']
    
    if path.is_file():
        if any(str(path).endswith(ext) for ext in code_extensions):
            return [str(path)]
        return []
    
    # Search for code files recursively (limit to reasonable depth)
    for ext in code_extensions:
        for file in path.rglob(f'*{ext}'):
            if file.is_file():
                # Skip common exclude patterns
                if not any(exclude in str(file) for exclude in ['node_modules', '__pycache__', '.git', 'venv', 'env']):
                    code_files.append(str(file))
    
    return code_files


def run_dependency_scan(filepath: str, scan_id=None) -> Dict:
    """
    Run dependency scan with optional progress callback
    Enhanced with more detailed progress updates
    """
    from .stream_handler import progress_streamer
    
    try:
        if scan_id:
            progress_streamer.send_progress(scan_id, "Initializing dependency scanner...", 15)
            time.sleep(0.3)  # Small delay to ensure frontend connects
        
        from src.core.dependency_extractor import DependencyExtractor
        from src.core.vulnerability_scanner import VulnerabilityScanner
        
        if scan_id:
            progress_streamer.send_progress(scan_id, "✓ Scanner initialized", 20)
            time.sleep(0.2)
        
        extractor = DependencyExtractor()
        path = Path(filepath)
        all_dependencies = []
        
        if scan_id:
            progress_streamer.send_progress(scan_id, f"Reading file: {path.name}...", 25)
            time.sleep(0.2)
        
        # Check if it's a file or directory
        if path.is_file():
            # Single file - extract directly
            print(f"Scanning single dependency file: {filepath}")
            
            if scan_id:
                progress_streamer.send_progress(scan_id, f"Extracting dependencies from {path.name}...", 30)
                time.sleep(0.2)
            
            dependencies = extractor.extract_dependencies(str(path))
            if dependencies:
                all_dependencies.extend(dependencies)
                if scan_id:
                    progress_streamer.send_progress(
                        scan_id, 
                        f"✓ Found {len(dependencies)} dependencies",
                        40
                    )
                    time.sleep(0.2)
        else:
            # Directory - find and scan all dependency files
            print(f"Scanning directory for dependency files: {filepath}")
            
            if scan_id:
                progress_streamer.send_progress(scan_id, "Searching for dependency files...", 25)
                time.sleep(0.2)
            
            dependency_files = find_dependency_files(filepath)
            
            if not dependency_files:
                print("No dependency files found in directory")
                if scan_id:
                    progress_streamer.send_progress(scan_id, "No dependency files found", 100, 'warning')
                return {
                    'vulnerabilities': [],
                    'scannedPackages': 0,
                    'summary': {
                        'total_dependencies': 0,
                        'vulnerable_count': 0,
                        'safe_count': 0
                    }
                }
            
            print(f"Found {len(dependency_files)} dependency file(s): {dependency_files}")
            
            if scan_id:
                progress_streamer.send_progress(
                    scan_id,
                    f"Found {len(dependency_files)} dependency file(s)",
                    30
                )
                time.sleep(0.2)
            
            for idx, dep_file in enumerate(dependency_files):
                try:
                    if scan_id:
                        progress_streamer.send_progress(
                            scan_id,
                            f"Reading {Path(dep_file).name}...",
                            30 + (idx * 5)
                        )
                        time.sleep(0.1)
                    
                    deps = extractor.extract_dependencies(dep_file)
                    if deps:
                        all_dependencies.extend(deps)
                        print(f"Extracted {len(deps)} dependencies from {dep_file}")
                        
                        if scan_id:
                            progress_streamer.send_progress(
                                scan_id,
                                f"✓ Extracted {len(deps)} dependencies from {Path(dep_file).name}",
                                35 + (idx * 5)
                            )
                            time.sleep(0.1)
                except Exception as e:
                    print(f"Error extracting from {dep_file}: {e}")
                    continue
        
        if not all_dependencies:
            print("No dependencies extracted")
            if scan_id:
                progress_streamer.send_progress(scan_id, "No dependencies found to scan", 100, 'warning')
            return {
                'vulnerabilities': [],
                'scannedPackages': 0,
                'summary': {
                    'total_dependencies': 0,
                    'vulnerable_count': 0,
                    'safe_count': 0
                }
            }
        
        print(f"Total dependencies extracted: {len(all_dependencies)}")
        
        if scan_id:
            progress_streamer.send_progress(
                scan_id,
                f"Scanning {len(all_dependencies)} dependencies for vulnerabilities...",
                50
            )
            time.sleep(0.3)
        
        # Scan for vulnerabilities with progress updates
        scanner = VulnerabilityScanner()
        
        # Scan each dependency with progress
        for idx, dep in enumerate(all_dependencies):
            dep_name = dep.get('name', 'unknown') if isinstance(dep, dict) else getattr(dep, 'name', 'unknown')
            
            if scan_id:
                progress_streamer.send_progress(
                    scan_id,
                    f"Checking {dep_name}...",
                    50 + int((idx / len(all_dependencies)) * 35)
                )
                time.sleep(0.1)
        
        results = scanner.scan_dependencies(all_dependencies)
        
        print(f"Scan completed. Processing results...")
        
        if scan_id:
            vuln_count = len(results.get('vulnerable_dependencies', []))
            safe_count = len(all_dependencies) - vuln_count
            
            progress_streamer.send_progress(
                scan_id,
                f"✓ Found {vuln_count} vulnerable dependencies, {safe_count} safe",
                90
            )
            time.sleep(0.2)
        
        # Format for frontend
        formatted_results = format_dependency_results(results, all_dependencies)
        
        if scan_id:
            progress_streamer.send_progress(
                scan_id,
                "Preparing report...",
                95
            )
            time.sleep(0.1)
        
        print(f"Found {len(formatted_results.get('vulnerabilities', []))} vulnerabilities")
        
        return formatted_results
        
    except Exception as e:
        print(f"Error in dependency scan: {e}")
        import traceback
        traceback.print_exc()
        if scan_id:
            progress_streamer.send_progress(scan_id, f"Error: {str(e)}", 100, 'error')
        raise


def format_dependency_results(scan_results: Dict, dependencies: List) -> Dict:
    """Format dependency scan results for frontend display"""
    vulnerabilities = []
    
    # Process vulnerable dependencies
    vulnerable_deps = scan_results.get('vulnerable_dependencies', [])
    
    if not vulnerable_deps and hasattr(scan_results, 'vulnerable_dependencies'):
        vulnerable_deps = scan_results.vulnerable_dependencies
    
    print(f"Processing {len(vulnerable_deps)} vulnerable dependencies")
    
    for dep in vulnerable_deps:
        # Handle both dict and object formats
        if isinstance(dep, dict):
            dep_name = dep.get('name')
            dep_version = dep.get('version', 'Unknown')
            dep_vulns = dep.get('vulnerabilities', [])
        else:
            dep_name = getattr(dep, 'name', None)
            dep_version = getattr(dep, 'version', 'Unknown')
            dep_vulns = getattr(dep, 'vulnerabilities', [])
        
        for vuln in dep_vulns:
            # Handle both dict and object formats
            if isinstance(vuln, dict):
                vuln_data = vuln
            else:
                vuln_data = vuln.__dict__ if hasattr(vuln, '__dict__') else {}
            
            vulnerabilities.append({
                'package': dep_name,
                'version': dep_version,
                'severity': vuln_data.get('severity', 'UNKNOWN').upper(),
                'title': f"{vuln_data.get('cve_id', 'N/A')}: {vuln_data.get('description', 'Vulnerability detected')[:100]}",
                'description': vuln_data.get('description', 'No description available'),
                'cveId': vuln_data.get('cve_id'),
                'cvssScore': vuln_data.get('cvss_score'),
                'fixedVersion': vuln_data.get('fixed_version'),
                'publishedDate': vuln_data.get('published_date'),
            })
    
    # Calculate summary
    summary = {
        'total_dependencies': scan_results.get('total_dependencies', len(dependencies)),
        'vulnerable_count': len(vulnerable_deps),
        'safe_count': scan_results.get('total_dependencies', len(dependencies)) - len(vulnerable_deps),
        'unknown_count': 0,
        'severity_summary': {}
    }
    
    # Calculate severity summary
    for vuln in vulnerabilities:
        sev = vuln.get('severity', 'UNKNOWN')
        summary['severity_summary'][sev] = summary['severity_summary'].get(sev, 0) + 1
    
    return {
        'vulnerabilities': vulnerabilities,
        'scannedPackages': summary['total_dependencies'],
        'summary': summary,
        'vulnerable_dependencies': vulnerable_deps,
        'safe_dependencies': scan_results.get('safe_dependencies', []),
        'unknown_dependencies': scan_results.get('unknown_dependencies', [])
    }


def run_code_scan(filepath: str, scan_id=None) -> Dict:
    """
    Run code security scan on file or directory
    Enhanced with detailed progress updates
    """
    from .stream_handler import progress_streamer
    
    try:
        if scan_id:
            progress_streamer.send_progress(scan_id, "Initializing static code scanner...", 15)
            time.sleep(0.3)  # Small delay to ensure frontend connects
        
        from src.scanners.enhanced_static_scanner import EnhancedStaticScanner
        
        if scan_id:
            progress_streamer.send_progress(scan_id, "Loading vulnerability patterns...", 20)
            time.sleep(0.2)
        
        scanner = EnhancedStaticScanner()
        
        if scan_id:
            progress_streamer.send_progress(scan_id, "✓ Scanner initialized successfully", 30)
            time.sleep(0.2)
        
        path = Path(filepath)
        
        # Determine what we're scanning
        if path.is_file():
            if scan_id:
                progress_streamer.send_progress(
                    scan_id, 
                    f"Analyzing file: {path.name}...",
                    40
                )
                time.sleep(0.2)
            
            print(f"Scanning single code file: {filepath}")
            vulnerabilities = scanner.scan_file(str(filepath))
            results = {str(filepath): vulnerabilities} if vulnerabilities else {}
            
            if scan_id:
                issue_count = len(vulnerabilities) if vulnerabilities else 0
                progress_streamer.send_progress(
                    scan_id,
                    f"File analyzed: Found {issue_count} potential issue(s)",
                    70
                )
                time.sleep(0.2)
        else:
            # Directory scanning
            code_files = find_code_files(filepath)
            total_files = len(code_files)
            
            if scan_id:
                progress_streamer.send_progress(
                    scan_id,
                    f"Found {total_files} code file(s) to scan",
                    35
                )
                time.sleep(0.2)
            
            print(f"Scanning directory for code files: {filepath}")
            
            if scan_id and total_files > 0:
                progress_streamer.send_progress(
                    scan_id,
                    "Starting file-by-file analysis...",
                    40
                )
                time.sleep(0.2)
            
            results = {}
            for idx, code_file in enumerate(code_files):
                if scan_id:
                    progress_streamer.send_progress(
                        scan_id,
                        f"Scanning: {Path(code_file).name}...",
                        40 + int((idx / max(total_files, 1)) * 40)
                    )
                    time.sleep(0.1)
                
                try:
                    vulns = scanner.scan_file(code_file)
                    if vulns:
                        results[code_file] = vulns
                except Exception as e:
                    print(f"Error scanning {code_file}: {e}")
                    continue
        
        print(f"Code scan completed. Found issues in {len(results)} file(s)")
        
        if scan_id:
            total_issues = sum(len(v) for v in results.values())
            progress_streamer.send_progress(
                scan_id,
                f"✓ Analysis complete: {total_issues} security issue(s) in {len(results)} file(s)",
                90
            )
            time.sleep(0.2)
        
        # Format for frontend
        formatted_results = format_code_results(results)
        
        if scan_id:
            progress_streamer.send_progress(
                scan_id,
                "Preparing results...",
                95
            )
            time.sleep(0.1)
        
        return formatted_results
        
    except Exception as e:
        print(f"Error in code scan: {e}")
        import traceback
        traceback.print_exc()
        if scan_id:
            progress_streamer.send_progress(scan_id, f"Error: {str(e)}", 100, 'error')
        raise


def format_code_results(scan_results: Dict) -> Dict:
    """Format code scan results for frontend display"""
    vulnerabilities = []
    files_scanned = 0
    
    for file_path, findings in scan_results.items():
        files_scanned += 1
        for finding in findings:
            # Handle both dict and object formats
            if isinstance(finding, dict):
                vuln = finding
            else:
                vuln = finding.to_dict() if hasattr(finding, 'to_dict') else finding.__dict__
            
            # Format specifically for code display
            vulnerabilities.append({
                'package': 'code',  # Identifier for frontend
                'version': Path(file_path).name,  # File name
                'severity': vuln.get('severity', 'MEDIUM').upper(),
                'type': vuln.get('type', 'SECURITY_ISSUE'),
                'title': f"{vuln.get('type', 'Security Issue')} detected",
                'description': vuln.get('description', 'Security issue detected in code'),
                'code': vuln.get('code', ''),  # Actual vulnerable code
                'line': vuln.get('line', 0),
                'column': vuln.get('column', 0),
                'file_path': str(file_path),
                'recommendation': vuln.get('recommendation', vuln.get('remediation', 'Review and fix this security issue')),
                # 'confidence': vuln.get('confidence', 'MEDIUM'),
                'cveId': vuln.get('cwe'),  # CWE ID for code issues
                'cvssScore': None,  # Not applicable for code scans
                'fixedVersion': None,  # Not applicable for code scans
                'references': []
            })
    
    # Calculate severity summary
    severity_summary = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
    for vuln in vulnerabilities:
        sev = vuln.get('severity', 'MEDIUM')
        if sev in severity_summary:
            severity_summary[sev] += 1
    
    return {
        'vulnerabilities': vulnerabilities,
        'scannedPackages': files_scanned,
        'summary': {
            'total_files': files_scanned,
            'total_issues': len(vulnerabilities),
            'severity_summary': severity_summary
        }
    }


def run_full_scan(filepath: str, scan_code_flag: bool = True, scan_id=None) -> Dict:
    """
    Run comprehensive scan (dependencies + code)
    Returns combined results for frontend
    """
    from .stream_handler import progress_streamer
    
    results = {
        'dependency_scan': None,
        'code_scan': None,
        'combined_vulnerabilities': [],
        'summary': {}
    }
    
    try:
        print(f"Starting full scan on: {filepath}")
        
        if scan_id:
            progress_streamer.send_progress(scan_id, "Starting dependency analysis...", 10)
            time.sleep(0.2)
        
        # 1. Dependency scan
        dep_results = run_dependency_scan(filepath, scan_id)
        results['dependency_scan'] = dep_results
        results['combined_vulnerabilities'].extend(dep_results.get('vulnerabilities', []))
        
        if scan_id:
            dep_count = len(dep_results.get('vulnerabilities', []))
            progress_streamer.send_progress(
                scan_id,
                f"✓ Dependency scan complete: {dep_count} issues found",
                45
            )
            time.sleep(0.3)
        
        # 2. Code scan (if enabled)
        code_results = {'vulnerabilities': [], 'scannedPackages': 0, 'summary': {}}
        if scan_code_flag:
            if scan_id:
                progress_streamer.send_progress(scan_id, "Starting code security analysis...", 50)
                time.sleep(0.2)
            
            code_results = run_code_scan(filepath, scan_id)
            results['code_scan'] = code_results
            results['combined_vulnerabilities'].extend(code_results.get('vulnerabilities', []))
            
            if scan_id:
                code_count = len(code_results.get('vulnerabilities', []))
                progress_streamer.send_progress(
                    scan_id,
                    f"✓ Code scan complete: {code_count} issues found",
                    95
                )
                time.sleep(0.2)
        
        # 3. Combined summary with CORRECT package count
        results['summary'] = {
            'total_vulnerabilities': len(results['combined_vulnerabilities']),
            'dependency_issues': len(dep_results.get('vulnerabilities', [])),
            'code_issues': len(code_results.get('vulnerabilities', [])),
            'scanned_packages': dep_results.get('scannedPackages', 0),
            'scanned_files': code_results.get('scannedPackages', 0),
            'severity_breakdown': calculate_combined_severity(results['combined_vulnerabilities'])
        }
        
        # ADD scannedPackages at root level for frontend
        results['scannedPackages'] = dep_results.get('scannedPackages', 0) + code_results.get('scannedPackages', 0)
        results['vulnerabilities'] = results['combined_vulnerabilities']
        
        print(f"Full scan completed: {results['summary']}")
        
        return results
        
    except Exception as e:
        print(f"Error in full scan: {e}")
        import traceback
        traceback.print_exc()
        if scan_id:
            progress_streamer.send_progress(scan_id, f"Error: {str(e)}", 100, 'error')
        raise


def calculate_combined_severity(vulnerabilities: List[Dict]) -> Dict:
    """Calculate severity breakdown for combined results"""
    summary = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'UNKNOWN': 0}
    for vuln in vulnerabilities:
        sev = vuln.get('severity', 'UNKNOWN').upper()
        if sev in summary:
            summary[sev] += 1
        else:
            summary['UNKNOWN'] += 1
    return summary


def parse_scan_results(raw_results: Dict) -> Dict:
    """Format scan results for frontend (adds risk score)"""
    vulnerabilities = raw_results.get('vulnerabilities', [])
    
    # For full scan, get combined vulnerabilities
    if 'combined_vulnerabilities' in raw_results:
        vulnerabilities = raw_results.get('combined_vulnerabilities', [])
    
    risk_score = calculate_risk_score(vulnerabilities)
    
    return {
        **raw_results,
        'vulnerabilities': vulnerabilities,
        'riskScore': risk_score
    }


def calculate_risk_score(vulnerabilities: List[Dict]) -> int:
    """Calculate risk score 0-100"""
    if not vulnerabilities:
        return 0
    
    severity_weights = {
        'CRITICAL': 10,
        'HIGH': 7,
        'MEDIUM': 4,
        'LOW': 1,
        'UNKNOWN': 2
    }
    
    total_score = sum(
        severity_weights.get(v.get('severity', 'UNKNOWN').upper(), 0)
        for v in vulnerabilities
    )
    
    max_possible = len(vulnerabilities) * 10
    risk_score = min(int((total_score / max_possible) * 100), 100) if max_possible > 0 else 0
    
    return risk_score


def generate_export_file(scan: Dict, export_format: str) -> str:
    """Generate export file (CSV or JSON)"""
    temp_dir = tempfile.gettempdir()
    filename = f"scan_{scan['id']}_{int(time.time())}.{export_format}"
    filepath = os.path.join(temp_dir, filename)
    
    vulnerabilities = scan.get('result', {}).get('vulnerabilities', [])
    
    if export_format == 'json':
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump({
                'scan_id': scan['id'],
                'scan_name': scan['name'],
                'timestamp': scan['timestamp'],
                'scan_type': scan.get('type'),
                'summary': scan.get('result', {}).get('summary'),
                'vulnerabilities': vulnerabilities
            }, f, indent=2)
    else:  # CSV
        with open(filepath, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=[
                'package', 'version', 'severity', 'cveId',
                'cvssScore', 'description', 'fixedVersion', 'file_path'
            ])
            writer.writeheader()
            
            for vuln in vulnerabilities:
                writer.writerow({
                    'package': vuln.get('package', ''),
                    'version': vuln.get('version', ''),
                    'severity': vuln.get('severity', ''),
                    'cveId': vuln.get('cveId', ''),
                    'cvssScore': vuln.get('cvssScore', ''),
                    'description': (vuln.get('description', '')[:200] + '...') if len(vuln.get('description', '')) > 200 else vuln.get('description', ''),
                    'fixedVersion': vuln.get('fixedVersion', ''),
                    'file_path': vuln.get('file_path', '')
                })
    
    return filepath
