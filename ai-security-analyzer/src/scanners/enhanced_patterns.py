"""
Enhanced Vulnerability Patterns - COMPLETE VERSION
Includes Priority 1 Critical Patterns for Multi-Language Support

Total Patterns: 18 (10 existing + 8 Priority 1 additions)
Coverage: Python, JavaScript, PHP, JSON, Java, C/C++, Go
"""

ENHANCED_VULNERABILITY_PATTERNS = {
    
    # ========== EXISTING PATTERNS ==========
    
    "SQL_INJECTION": {
        'patterns': [
            r"(execute|executemany|query)\s*\(\s*[\"'].*?(SELECT|UPDATE|DELETE|INSERT|CREATE|DROP).*?[\"']\s*\+",
            r"(execute|executemany|query)\s*\(\s*[\"'].*?%s",
            r"f[\"'].*?(SELECT|UPDATE|DELETE|INSERT).*?\{.*?\}",
            r"[\"'].*?(SELECT|UPDATE|DELETE|INSERT).*?[\"'].*?\.format",
            r"(mysql_query|mysqli_query|pg_query)\s*\(",
            r"(SELECT|INSERT|UPDATE|DELETE).*?[\"'].*?\.",
            r"[\"'](SELECT|INSERT|UPDATE|DELETE).*?[\"']\s*[\+\.]",
        ],
        'severity': 'CRITICAL',
        'description': 'Potential SQL Injection vulnerability detected',
        'remediation': 'Use parameterized queries or prepared statements',
        'cwe': 'CWE-89'
    },
    
    "COMMAND_INJECTION": {
        'patterns': [
            r"os\.system\s*\(",
            r"subprocess\.(call|Popen|run)\s*\(.*?shell\s*=\s*True",
            r"Runtime\.getRuntime\(\)\.exec",
            r"exec\.Command",
            r"system\s*\(",
            r"shell_exec\s*\(",
            r"passthru\s*\(",
            r"popen\s*\(",
        ],
        'severity': 'CRITICAL',
        'description': 'Potential command injection vulnerability',
        'remediation': 'Avoid shell execution with user input, use safe alternatives',
        'cwe': 'CWE-78'
    },
    
    "CODE_INJECTION": {
        'patterns': [
            r"\beval\s*\(",
            r"\bexec\s*\(",
            r"Function\s*\(",
            r"assert\s*\(",
            r"create_function\s*\(",
        ],
        'severity': 'CRITICAL',
        'description': 'Code injection vulnerability - dangerous code execution',
        'remediation': 'Never use eval/exec/assert with user input',
        'cwe': 'CWE-94'
    },
    
    "INSECURE_DESERIALIZATION": {
        'patterns': [
            r"pickle\.loads?",
            r"yaml\.load\s*\(",
            r"marshal\.loads",
            r"unserialize\s*\(",
            r"ObjectInputStream",
        ],
        'severity': 'CRITICAL',
        'description': 'Insecure deserialization of untrusted data',
        'remediation': 'Use safe alternatives: yaml.safe_load(), json.loads()',
        'cwe': 'CWE-502'
    },
    
    "HARDCODED_SECRETS": {
        'patterns': [
            r"(password|passwd|pwd|api_key|apikey|secret_key|access_key)\s*=\s*[\"'][^\"']{8,}[\"']",
            r"(jwt_secret|JWT_SECRET|auth_token|bearer_token)\s*=\s*[\"'][^\"']{10,}[\"']",
            r"sk\-[a-zA-Z0-9]{20,}",
            r"A" + r"KIA[0-9A-Z]{16}",
            r"A" + r"Iza[0-9A-Za-z\\-_]{35}",
        ],
        'severity': 'HIGH',
        'description': 'Hardcoded credentials or secrets detected',
        'remediation': 'Use environment variables or secure vault',
        'cwe': 'CWE-798'
    },
    
    "WEAK_CRYPTO": {
        'patterns': [
            r"hashlib\.(md5|sha1)\s*\(",
            r"Crypto\.Hash\.(MD5|SHA1)",
            r"\bmd5\s*\(",
            r"\bsha1\s*\(",
            r"MessageDigest\.getInstance\s*\(\s*[\"'](MD5|SHA-?1)",
            r"crypto/md5",
        ],
        'severity': 'MEDIUM',
        'description': 'Use of weak cryptographic algorithm',
        'remediation': 'Use SHA-256 or stronger hashing algorithms',
        'cwe': 'CWE-327'
    },
    
    "XSS": {
        'patterns': [
            r"\.innerHTML\s*=",
            r"document\.write\s*\(",
            r"dangerouslySetInnerHTML",
            r"\.html\s*\(",
            r"\becho\s+\$_(GET|POST|REQUEST)",
            r"\bprint\s+\$_(GET|POST|REQUEST)",
            r"<\?=\s*\$_(GET|POST|REQUEST)",
        ],
        'severity': 'HIGH',
        'description': 'Cross-Site Scripting (XSS) vulnerability',
        'remediation': 'Sanitize and escape user input before output',
        'cwe': 'CWE-79'
    },
    
    "PATH_TRAVERSAL": {
        'patterns': [
            r"\.\./",
            r"\.\.\\",
            r"(open|file_get_contents|readFile|include|require)\s*\(.*?\+",
        ],
        'severity': 'HIGH',
        'description': 'Path traversal vulnerability',
        'remediation': 'Validate and sanitize file paths, use whitelist',
        'cwe': 'CWE-22'
    },
    
    "JSON_SECRETS": {
        'patterns': [
            r'"(password|passwd|api_key|apikey|secret)"\s*:\s*"[^"]{8,}"',
            r'"(aws_access_key_id|aws_secret_access_key)"\s*:\s*"',
            r'"(private_key|privateKey)"\s*:\s*"',
        ],
        'severity': 'HIGH',
        'description': 'Hardcoded credentials in JSON configuration',
        'remediation': 'Use environment variables or secret manager',
        'cwe': 'CWE-798'
    },
    
    "BUFFER_OVERFLOW": {
        'patterns': [
            r"\bstrcpy\s*\(",
            r"\bstrcat\s*\(",
            r"\bgets\s*\(",
            r"\bsprintf\s*\(",
        ],
        'severity': 'CRITICAL',
        'description': 'Buffer overflow vulnerability',
        'remediation': 'Use safe alternatives: strncpy, strncat, fgets, snprintf',
        'cwe': 'CWE-120'
    },
    
    
    # ========== PRIORITY 1 PATTERNS (NEW) ==========
    
    "PHP_SQL_INJECTION": {
        'patterns': [
            r"mysql_query\s*\(.*\$_(GET|POST|REQUEST|COOKIE)",
            r"mysqli_query\s*\(.*\$_(GET|POST|REQUEST|COOKIE)",
            r"[\"']SELECT.*[\"'].*\.\s*\$_(GET|POST|REQUEST)",
            r"[\"']INSERT.*[\"'].*\.\s*\$",
            r"[\"']UPDATE.*[\"'].*\.\s*\$",
            r"[\"']DELETE.*[\"'].*\.\s*\$",
            r"PDO.*query\s*\(.*\.\s*\$",
        ],
        'severity': 'CRITICAL',
        'description': 'PHP SQL Injection vulnerability detected',
        'remediation': 'Use PDO prepared statements or mysqli_prepare()',
        'cwe': 'CWE-89'
    },
    
    "PHP_CODE_INJECTION": {
        'patterns': [
            r"\beval\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)",
            r"\bassert\s*\(\s*\$_(GET|POST|REQUEST)",
            r"\bcreate_function\s*\(",
            r"preg_replace\s*\(.*/.*e",
        ],
        'severity': 'CRITICAL',
        'description': 'PHP code injection vulnerability detected',
        'remediation': 'Avoid eval/assert with user input, use safe alternatives',
        'cwe': 'CWE-94'
    },
    
    "PHP_COMMAND_INJECTION": {
        'patterns': [
            r"\bsystem\s*\(.*\$_(GET|POST|REQUEST)",
            r"\bexec\s*\(.*\$_(GET|POST|REQUEST)",
            r"shell_exec\s*\(.*\$_(GET|POST|REQUEST)",
            r"passthru\s*\(.*\$_(GET|POST|REQUEST)",
            r"\bpopen\s*\(.*\$_(GET|POST)",
            r"proc_open\s*\(.*\$_(GET|POST)",
        ],
        'severity': 'CRITICAL',
        'description': 'PHP command injection vulnerability',
        'remediation': 'Avoid shell commands with user input or use escapeshellarg()',
        'cwe': 'CWE-78'
    },
    
    "PHP_FILE_INCLUSION": {
        'patterns': [
            r"\binclude\s*\(.*\$_(GET|POST|REQUEST)",
            r"\brequire\s*\(.*\$_(GET|POST|REQUEST)",
            r"include_once\s*\(.*\$_(GET|POST)",
            r"require_once\s*\(.*\$_(GET|POST)",
        ],
        'severity': 'CRITICAL',
        'description': 'PHP file inclusion vulnerability (LFI/RFI)',
        'remediation': 'Use whitelist of allowed files, validate input',
        'cwe': 'CWE-98'
    },
    
    "JAVA_SQL_INJECTION": {
        'patterns': [
            # Java-specific only (removed too-broad pattern)
            r"Statement.*executeQuery\s*\(\s*[\"'].*\+",
            r"createStatement\(\).*execute",
            r"Statement.*execute\s*\(.*\+",
            # REMOVED: r"[\"']SELECT.*[\"'].*\+"  ← Too broad!
        ],
        'severity': 'CRITICAL',
        'description': 'Java SQL Injection vulnerability',
        'remediation': 'Use PreparedStatement with parameterized queries',
        'cwe': 'CWE-89'
    },
    
    "JAVA_COMMAND_INJECTION": {
        'patterns': [
            r"Runtime\.getRuntime\(\)\.exec\s*\(.*\+",
            r"ProcessBuilder.*\+",
            r"\.exec\s*\(\s*[\"'].*\+",
        ],
        'severity': 'CRITICAL',
        'description': 'Java command injection vulnerability',
        'remediation': 'Validate input, use ProcessBuilder with array',
        'cwe': 'CWE-78'
    },
    
    "GO_SQL_INJECTION": {
        'patterns': [
            r"db\.Query\s*\(\s*[\"'].*\+",
            r"db\.Exec\s*\(\s*[\"'].*\+",
            r"\.QueryRow\s*\(.*\+",
            # Add Go-specific := patterns
            r":=\s*[\"']SELECT.*[\"'].*\+",
            r":=\s*[\"']INSERT.*[\"'].*\+",
            r":=\s*[\"']UPDATE.*[\"'].*\+",
            r":=\s*[\"']DELETE.*[\"'].*\+",
        ],
        'severity': 'CRITICAL',
        'description': 'Go SQL Injection vulnerability',
        'remediation': 'Use parameterized queries: db.Query("SELECT * FROM users WHERE id = ?", id)',
        'cwe': 'CWE-89'
    },
    
    "GO_COMMAND_INJECTION": {
        'patterns': [
            r"exec\.Command\s*\(.*\+",
            r"syscall\.Exec\s*\(.*\+",
        ],
        'severity': 'CRITICAL',
        'description': 'Go command injection vulnerability',
        'remediation': 'Validate input, use exec.Command with separate arguments',
        'cwe': 'CWE-78'
    },
}
