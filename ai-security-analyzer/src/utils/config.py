import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

# Project paths
PROJECT_ROOT = Path(__file__).parent.parent.parent
DATA_DIR = PROJECT_ROOT / "data"
CACHE_DIR = DATA_DIR / "cve_cache"
REPORTS_DIR = DATA_DIR / "reports"

# Create directories if they don't exist
CACHE_DIR.mkdir(parents=True, exist_ok=True)
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

# NVD API Configuration
NVD_API_KEY = os.getenv("NVD_API_KEY", "")  # Optional but recommended
NVD_API_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Severity levels
SEVERITY_LEVELS = {
    "CRITICAL": {"min": 9.0, "max": 10.0, "color": "red"},
    "HIGH": {"min": 7.0, "max": 8.9, "color": "orange"},
    "MEDIUM": {"min": 4.0, "max": 6.9, "color": "yellow"},
    "LOW": {"min": 0.1, "max": 3.9, "color": "green"},
    "NONE": {"min": 0.0, "max": 0.0, "color": "blue"}
}

# Static code analysis patterns
VULNERABILITY_PATTERNS = {
    "SQL_INJECTION": [
        r"execute\s*\(\s*['\"].*%s.*['\"]",
        r"cursor\.execute\s*\(.*\+",
        r"SELECT.*WHERE.*=\s*['\"]?\s*\+",
    ],
    "XSS": [
        r"innerHTML\s*=",
        r"document\.write\s*\(",
        r"eval\s*\(",
    ],
    "INSECURE_DESERIALIZATION": [
        r"pickle\.loads",
        r"yaml\.load\s*\(",
        r"marshal\.loads",
    ],
    "HARDCODED_SECRETS": [
        r"password\s*=\s*['\"][^'\"]+['\"]",
        r"api_key\s*=\s*['\"][^'\"]+['\"]",
        r"secret\s*=\s*['\"][^'\"]+['\"]",
    ],
    "WEAK_CRYPTO": [
        r"md5\s*\(",
        r"sha1\s*\(",
        r"DES\.",
    ],
    "PATH_TRAVERSAL": [
        r"open\s*\(.*\+",
        r"os\.path\.join\s*\(.*\+",
    ],
}
