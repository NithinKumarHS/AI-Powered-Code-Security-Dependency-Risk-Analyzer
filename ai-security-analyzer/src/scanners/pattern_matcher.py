"""
Fixed Pattern Matcher - Pure Regex with Deduplication
"""

import re
from typing import List, Dict, Set, Tuple
import logging

logger = logging.getLogger(__name__)


class PatternMatcher:
    """
    High-performance pattern matching with deduplication
    """
    
    def __init__(self, patterns: Dict[str, Dict]):
        self.patterns = patterns
        self.compiled_patterns = self._compile_all_patterns()
        logger.info(f"Compiled {len(self.compiled_patterns)} vulnerability pattern types")
    
    def _compile_all_patterns(self) -> Dict[str, List[Tuple]]:
        compiled = {}
        total_patterns = 0
        
        for vuln_type, pattern_info in self.patterns.items():
            patterns_list = pattern_info.get('patterns', [])
            compiled_list = []
            
            for pattern in patterns_list:
                try:
                    compiled_regex = re.compile(pattern, re.IGNORECASE | re.MULTILINE)
                    compiled_list.append((compiled_regex, pattern_info))
                    total_patterns += 1
                except re.error as e:
                    logger.warning(f"Invalid regex in {vuln_type}: {pattern} - {e}")
            
            if compiled_list:
                compiled[vuln_type] = compiled_list
        
        logger.info(f"Total compiled patterns: {total_patterns}")
        return compiled
    
    def scan_text(self, text: str, line_number: int = 1) -> List[Dict]:
        matches = []
        seen_types = set()
        
        for vuln_type, pattern_list in self.compiled_patterns.items():
            for compiled_pattern, pattern_info in pattern_list:
                match = compiled_pattern.search(text)
                if match and vuln_type not in seen_types:
                    match_dict = {
                        'vuln_type': vuln_type,
                        'line': line_number,
                        'column': match.start(),
                        'severity': pattern_info.get('severity', 'MEDIUM'),
                        'description': pattern_info.get('description', ''),
                        'remediation': pattern_info.get('remediation', ''),
                        'cwe': pattern_info.get('cwe', ''),
                        'matched_text': match.group()[:100]
                    }
                    matches.append(match_dict)
                    seen_types.add(vuln_type)
                    break
        
        return matches
    
    def _deduplicate_findings(self, findings: List[Dict]) -> List[Dict]:
        """
        Remove duplicate detections on same line.
        Improved: CODE_INJECTION with exec/system → treated as COMMAND
        """
        pattern_priority = {
            # Language-specific (HIGH - 10)
            'PHP_SQL_INJECTION': 10,
            'PHP_CODE_INJECTION': 10,
            'PHP_COMMAND_INJECTION': 10,
            'PHP_FILE_INCLUSION': 10,
            'JAVA_SQL_INJECTION': 10,
            'JAVA_COMMAND_INJECTION': 10,
            'GO_SQL_INJECTION': 10,
            'GO_COMMAND_INJECTION': 10,
            
            # General (LOW - 1)
            'SQL_INJECTION': 1,
            'COMMAND_INJECTION': 1,
            'CODE_INJECTION': 1,
        }
        
        grouped = {}
        for finding in findings:
            line = finding.get('line', 0)
            vuln_type = finding.get('vuln_type', '')
            matched_text = finding.get('matched_text', '').lower()
            
            # IMPROVED: Better category detection
            if 'SQL' in vuln_type.upper():
                category = 'SQL_INJECTION'
            elif 'COMMAND' in vuln_type.upper():
                category = 'COMMAND_INJECTION'
            elif 'CODE' in vuln_type.upper():
                # KEY FIX: exec/system in CODE_INJECTION → treat as COMMAND
                if any(cmd in matched_text for cmd in ['exec(', 'system(', 'shell_exec(', 'runtime.getruntime']):
                    category = 'COMMAND_INJECTION'  # ← This fixes the duplicate!
                else:
                    category = 'CODE_INJECTION'
            elif 'FILE' in vuln_type.upper() and 'INCLUSION' in vuln_type.upper():
                category = 'FILE_INCLUSION'
            else:
                category = vuln_type
            
            key = (line, category)
            priority = pattern_priority.get(vuln_type, 0)
            
            if key not in grouped or priority > grouped[key]['priority']:
                grouped[key] = {'finding': finding, 'priority': priority}
        
        deduplicated = [item['finding'] for item in grouped.values()]
        deduplicated.sort(key=lambda x: (x.get('line', 0), x.get('column', 0)))
        return deduplicated

        
    def scan_lines(self, lines: List[str]) -> List[Dict]:
        all_matches = []
        
        for line_num, line in enumerate(lines, start=1):
            if line.strip() and not line.strip().startswith('#') and not line.strip().startswith('//'):
                matches = self.scan_text(line, line_num)
                all_matches.extend(matches)
        
        # Deduplicate findings
        deduplicated = self._deduplicate_findings(all_matches)
        
        return deduplicated
    
    def scan_file_content(self, content: str) -> List[Dict]:
        lines = content.split('\n')
        return self.scan_lines(lines)
