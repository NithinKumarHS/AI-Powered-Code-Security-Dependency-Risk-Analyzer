"""
AI-Powered Static Code Security Scanner
Detects security vulnerabilities using pattern matching and AST analysis
"""

import re
import ast
from pathlib import Path
from typing import List, Dict, Optional, Set
from dataclasses import dataclass, asdict
from functools import lru_cache
from concurrent.futures import ThreadPoolExecutor
import hashlib

try:
    from ..utils.logger import logger
except ImportError:
    import logging
    logger = logging.getLogger(__name__)

try:
    from .vulnerability_patterns import VULNERABILITY_PATTERNS
except ImportError:
    from vulnerability_patterns import VULNERABILITY_PATTERNS


@dataclass
class Finding:
    """Structured vulnerability finding with all required fields"""
    type: str
    severity: str
    line: int
    column: int
    code: str
    description: str
    remediation: str
    recommendation: str
    confidence: str
    file_path: Optional[str] = None
    
    def to_dict(self) -> Dict:
        """Convert to dictionary for CLI compatibility"""
        return asdict(self)
    
    def __getitem__(self, key):
        """Make Finding subscriptable like a dict for backward compatibility"""
        return getattr(self, key)
    
    def get(self, key, default=None):
        """Provide dict-like .get() method"""
        return getattr(self, key, default)


class StaticCodeScanner:
    """
    AI-powered static code analysis for security vulnerabilities
    
    Features:
    - Pattern-based vulnerability detection
    - Multi-language support (Python, JavaScript, Java, PHP, etc.)
    - File and directory scanning
    - Caching for performance
    - Confidence scoring
    """
    
    def __init__(self):
        """Initialize scanner with compiled patterns"""
        self.patterns = VULNERABILITY_PATTERNS
        self.compiled_patterns = self._compile_patterns()
        self.file_cache = {}
        self.taint_sources = {'request', 'input', 'argv', 'environ', 'args', 'params'}
        
        logger.info("StaticCodeScanner initialized")
    
    def _compile_patterns(self) -> Dict[str, Dict]:
        """Pre-compile all regex patterns for performance optimization"""
        compiled = {}
        
        for vuln_type, pattern_obj in self.patterns.items():
            try:
                # Handle both VulnerabilityPattern objects and dicts
                if hasattr(pattern_obj, 'patterns'):
                    patterns = pattern_obj.patterns
                    severity = pattern_obj.severity
                    description = pattern_obj.description
                    remediation = pattern_obj.remediation
                else:
                    patterns = pattern_obj.get('patterns', [])
                    severity = pattern_obj.get('severity', 'MEDIUM')
                    description = pattern_obj.get('description', '')
                    remediation = pattern_obj.get('remediation', '')
                
                compiled_patterns = []
                for pattern in patterns:
                    try:
                        compiled_patterns.append(re.compile(pattern, re.IGNORECASE))
                    except re.error as e:
                        logger.warning(f"Invalid regex pattern in {vuln_type}: {pattern} - {e}")
                        continue
                
                compiled[vuln_type] = {
                    'patterns': compiled_patterns,
                    'severity': severity,
                    'description': description,
                    'remediation': remediation
                }
            except Exception as e:
                logger.error(f"Error compiling patterns for {vuln_type}: {e}")
                continue
        
        logger.info(f"Compiled {len(compiled)} vulnerability pattern categories")
        return compiled
    
    def _get_file_hash(self, file_path: Path) -> str:
        """Generate hash for caching"""
        try:
            with open(file_path, 'rb') as f:
                return hashlib.md5(f.read()).hexdigest()
        except Exception:
            return ""
    
    def scan_file(self, file_path: str, use_cache: bool = True) -> List[Dict]:
        """
        Scan a source code file for vulnerabilities
        
        Args:
            file_path: Path to the file to scan
            use_cache: Whether to use cached results
            
        Returns:
            List of dictionaries containing vulnerability details
        """
        path = Path(file_path)
        
        # Validation
        if not path.exists():
            logger.error(f"File not found: {file_path}")
            return []
        
        if not path.is_file():
            logger.error(f"Not a file: {file_path}")
            return []
        
        # Check cache
        if use_cache and path in self.file_cache:
            file_hash = self._get_file_hash(path)
            if self.file_cache[path]['hash'] == file_hash:
                logger.debug(f"Using cached results for {file_path}")
                return self.file_cache[path]['findings']
        
        vulnerabilities = []
        
        try:
            with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                lines = content.split('\n')
            
            # Perform regex-based pattern matching
            for vuln_type, pattern_info in self.compiled_patterns.items():
                findings = self._scan_patterns(
                    lines=lines,
                    pattern_info=pattern_info,
                    vuln_type=vuln_type,
                    file_path=str(path)
                )
                vulnerabilities.extend(findings)
            
            # Attempt AST-based analysis for Python files
            if path.suffix == '.py':
                ast_findings = self._ast_analysis(content, path)
                vulnerabilities.extend(ast_findings)
            
            # Deduplicate findings
            vulnerabilities = self._deduplicate_findings(vulnerabilities)
            
            # Cache results
            file_hash = self._get_file_hash(path)
            self.file_cache[path] = {
                'hash': file_hash,
                'findings': vulnerabilities
            }
            
            logger.info(f"Found {len(vulnerabilities)} potential issues in {path.name}")
            return vulnerabilities
            
        except Exception as e:
            logger.error(f"Error scanning file {file_path}: {e}")
            return []
    
    def _scan_patterns(self, lines: List[str], pattern_info: Dict, 
                      vuln_type: str, file_path: str) -> List[Dict]:
        """
        Scan lines for specific vulnerability patterns
        
        Args:
            lines: Source code lines
            pattern_info: Compiled pattern information
            vuln_type: Type of vulnerability
            file_path: Path to the file being scanned
            
        Returns:
            List of findings as dictionaries
        """
        findings = []
        reported_lines = set()  # Prevent duplicate reports on same line
        
        for line_num, line in enumerate(lines, 1):
            if line_num in reported_lines:
                continue
                
            for compiled_pattern in pattern_info['patterns']:
                try:
                    match = compiled_pattern.search(line)
                    if match:
                        # Calculate confidence based on context
                        confidence = self._calculate_confidence(line, match.group())
                        
                        finding = Finding(
                            type=vuln_type,
                            severity=pattern_info['severity'],
                            line=line_num,
                            column=match.start(),
                            code=line.strip(),
                            description=pattern_info['description'],
                            remediation=pattern_info['remediation'],
                            recommendation=pattern_info['remediation'],
                            confidence=confidence,
                            file_path=file_path
                        )
                        
                        findings.append(finding.to_dict())
                        reported_lines.add(line_num)
                        break  # Only report once per line
                        
                except Exception as e:
                    logger.debug(f"Pattern matching error on line {line_num}: {e}")
                    continue
        
        return findings
    
    def _calculate_confidence(self, code: str, match: str) -> str:
        """
        Calculate confidence level based on context clues
        
        Args:
            code: The line of code
            match: The matched pattern
            
        Returns:
            Confidence level: HIGH, MEDIUM, or LOW
        """
        code_lower = code.lower()
        
        # Low confidence indicators
        if any(indicator in code_lower for indicator in 
               ['test', 'example', 'sample', 'demo', 'mock']):
            return 'LOW'
        
        # Check if in comment
        if '#' in code and code.index('#') < code.index(match) if match in code else False:
            return 'LOW'
        
        # Medium confidence indicators
        if any(indicator in code_lower for indicator in 
               ['safe', 'sanitize', 'validate', 'clean']):
            return 'MEDIUM'
        
        # Default to HIGH confidence
        return 'HIGH'
    
    def _ast_analysis(self, content: str, file_path: Path) -> List[Dict]:
        """
        AST-based semantic analysis for Python code
        
        Args:
            content: Source code content
            file_path: Path to the file
            
        Returns:
            List of findings as dictionaries
        """
        findings = []
        
        try:
            tree = ast.parse(content)
            visitor = SecurityVisitor(file_path)
            visitor.visit(tree)
            
            # Convert Finding objects to dictionaries
            findings = [f.to_dict() if hasattr(f, 'to_dict') else f 
                       for f in visitor.findings]
            
        except SyntaxError as e:
            logger.debug(f"Syntax error in {file_path}, skipping AST analysis: {e}")
        except Exception as e:
            logger.debug(f"AST analysis error for {file_path}: {e}")
        
        return findings
    
    def _deduplicate_findings(self, findings: List[Dict]) -> List[Dict]:
        """
        Remove duplicate findings from multiple analysis passes
        
        Args:
            findings: List of finding dictionaries
            
        Returns:
            Deduplicated and sorted list of findings
        """
        seen = set()
        deduplicated = []
        
        for finding in findings:
            # Create unique key based on type, line, and code
            key = (
                finding.get('type', ''),
                finding.get('line', 0),
                finding.get('code', '')[:50]  # First 50 chars to avoid too long keys
            )
            
            if key not in seen:
                seen.add(key)
                deduplicated.append(finding)
        
        # Sort by severity and line number
        severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
        deduplicated.sort(key=lambda x: (
            severity_order.get(x.get('severity', 'MEDIUM'), 2),
            x.get('line', 0)
        ))
        
        return deduplicated
    
    def scan_directory(self, directory: str, extensions: List[str] = None,
                      parallel: bool = False, max_workers: int = 4) -> Dict[str, List[Dict]]:
        """
        Scan all files in a directory
        
        Args:
            directory: Path to directory to scan
            extensions: List of file extensions to scan (default: common code files)
            parallel: Whether to use parallel processing
            max_workers: Maximum number of parallel workers
            
        Returns:
            Dictionary mapping file paths to their findings
        """
        if extensions is None:
            extensions = ['.py', '.js', '.java', '.php', '.rb', '.go', '.ts', '.jsx', '.tsx', '.cpp', '.c', '.json']
        
        path = Path(directory)
        
        if not path.exists() or not path.is_dir():
            logger.error(f"Directory not found: {directory}")
            return {}
        
        # Collect all files to scan
        files = [str(f) for f in path.rglob('*') 
                if f.suffix in extensions and f.is_file()]
        
        logger.info(f"Scanning {len(files)} files in {directory}")
        
        all_vulnerabilities = {}
        
        if parallel and len(files) > 1:
            # Parallel processing
            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                results = executor.map(self.scan_file, files)
                
                for file_path, findings in zip(files, results):
                    if findings:
                        all_vulnerabilities[file_path] = findings
        else:
            # Sequential processing
            for file_path in files:
                results = self.scan_file(file_path)
                if results:
                    all_vulnerabilities[file_path] = results
        
        total_issues = sum(len(v) for v in all_vulnerabilities.values())
        logger.info(f"Scan complete: {total_issues} issues found across {len(all_vulnerabilities)} files")
        
        return all_vulnerabilities
    
    def get_summary(self, results: Dict[str, List[Dict]]) -> Dict:
        """
        Generate summary statistics from scan results
        
        Args:
            results: Scan results dictionary
            
        Returns:
            Summary statistics dictionary
        """
        summary = {
            'total_files': len(results),
            'total_issues': sum(len(v) for v in results.values()),
            'by_severity': {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0},
            'by_type': {},
            'by_confidence': {'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
        }
        
        for findings in results.values():
            for finding in findings:
                severity = finding.get('severity', 'MEDIUM')
                vuln_type = finding.get('type', 'UNKNOWN')
                confidence = finding.get('confidence', 'MEDIUM')
                
                summary['by_severity'][severity] = summary['by_severity'].get(severity, 0) + 1
                summary['by_type'][vuln_type] = summary['by_type'].get(vuln_type, 0) + 1
                summary['by_confidence'][confidence] = summary['by_confidence'].get(confidence, 0) + 1
        
        return summary


class SecurityVisitor(ast.NodeVisitor):
    """
    AST visitor for detecting security issues in Python code
    Provides semantic analysis beyond pattern matching
    """
    
    def __init__(self, file_path: Path):
        self.file_path = file_path
        self.findings = []
        self.current_function = None
    
    def visit_Call(self, node):
        """Detect dangerous function calls"""
        try:
            # Check for eval/exec
            if isinstance(node.func, ast.Name):
                if node.func.id in {'eval', 'exec'}:
                    self.findings.append(Finding(
                        type='CODE_INJECTION',
                        severity='CRITICAL',
                        line=node.lineno,
                        column=node.col_offset,
                        code=ast.unparse(node) if hasattr(ast, 'unparse') else str(node.func.id),
                        description='Use of dangerous eval/exec function',
                        remediation='Avoid eval/exec or use ast.literal_eval for safe evaluation',
                        recommendation='Avoid eval/exec or use ast.literal_eval for safe evaluation',
                        confidence='HIGH',
                        file_path=str(self.file_path)
                    ))
            
            # Check for pickle.loads
            if isinstance(node.func, ast.Attribute):
                if (hasattr(node.func.value, 'id') and 
                    node.func.value.id == 'pickle' and 
                    node.func.attr == 'loads'):
                    self.findings.append(Finding(
                        type='INSECURE_DESERIALIZATION',
                        severity='CRITICAL',
                        line=node.lineno,
                        column=node.col_offset,
                        code=ast.unparse(node) if hasattr(ast, 'unparse') else 'pickle.loads',
                        description='Insecure deserialization with pickle.loads',
                        remediation='Use json.loads or avoid deserializing untrusted data',
                        recommendation='Use json.loads or avoid deserializing untrusted data',
                        confidence='HIGH',
                        file_path=str(self.file_path)
                    ))
        except Exception as e:
            logger.debug(f"AST visit_Call error: {e}")
        
        self.generic_visit(node)
    
    def visit_Import(self, node):
        """Detect imports of insecure modules"""
        try:
            for alias in node.names:
                if alias.name in {'pickle', 'shelve', 'marshal'}:
                    self.findings.append(Finding(
                        type='INSECURE_DESERIALIZATION',
                        severity='MEDIUM',
                        line=node.lineno,
                        column=node.col_offset,
                        code=f'import {alias.name}',
                        description=f'Import of potentially unsafe {alias.name} module',
                        remediation='Use json or implement custom serialization with validation',
                        recommendation='Use json or implement custom serialization with validation',
                        confidence='MEDIUM',
                        file_path=str(self.file_path)
                    ))
        except Exception as e:
            logger.debug(f"AST visit_Import error: {e}")
        
        self.generic_visit(node)


# Convenience function for quick scanning
def scan_file(file_path: str) -> List[Dict]:
    """Convenience function to scan a single file"""
    scanner = StaticCodeScanner()
    return scanner.scan_file(file_path)


def scan_directory(directory: str, **kwargs) -> Dict[str, List[Dict]]:
    """Convenience function to scan a directory"""
    scanner = StaticCodeScanner()
    return scanner.scan_directory(directory, **kwargs)


if __name__ == '__main__':
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python static_code_scanner.py <file_or_directory>")
        sys.exit(1)
    
    target = sys.argv[1]
    scanner = StaticCodeScanner()
    
    if Path(target).is_file():
        results = scanner.scan_file(target)
        print(f"\nFound {len(results)} issues in {target}")
        for finding in results:
            print(f"  [{finding['severity']}] {finding['type']} at line {finding['line']}")
    else:
        results = scanner.scan_directory(target)
        summary = scanner.get_summary(results)
        print(f"\nScan Summary:")
        print(f"  Files scanned: {summary['total_files']}")
        print(f"  Total issues: {summary['total_issues']}")
        print(f"  By severity: {summary['by_severity']}")

