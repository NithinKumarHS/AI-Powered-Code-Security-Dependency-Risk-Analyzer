# 🔒 AI-Powered Code Security & Dependency Risk Analyzer

A comprehensive security analysis tool that scans project dependencies for known vulnerabilities (CVE/NVD) and performs static code analysis to detect security risks.

## ✨ Features

- **Dependency Vulnerability Scanning**: Automatically extracts and scans dependencies from:
  - Python (`requirements.txt`)
  - Node.js (`package.json`)
  - Java (`pom.xml`)
  - Ruby (`Gemfile`)
  - PHP (`composer.json`)

- **CVE/NVD Integration**: Maps dependencies to CPE identifiers and checks against National Vulnerability Database

- **Static Code Analysis**: AI-powered detection of security vulnerabilities:
  - SQL Injection
  - Cross-Site Scripting (XSS)
  - Insecure Deserialization
  - Hardcoded Secrets
  - Weak Cryptography
  - Path Traversal

- **Multiple Report Formats**: Console, JSON, HTML, and Excel reports

- **Severity Classification**: CRITICAL, HIGH, MEDIUM, LOW based on CVSS scores

## 🚀 Installation

### Prerequisites

- Python 3.8 or higher
- pip (Python package manager)

### Step-by-Step Installation

1. **Clone or download the project**:
Create project directory
mkdir ai-security-analyzer
cd ai-security-analyzer

text

2. **Install Python** (if not already installed):
   - **Windows**: Download from [python.org](https://www.python.org/downloads/)
   - **macOS**: `brew install python3`
   - **Linux**: `sudo apt-get install python3 python3-pip`

3. **Create virtual environment** (recommended):
python -m venv venv

Activate virtual environment:
Windows:
venv\Scripts\activate

macOS/Linux:
source venv/bin/activate

text

4. **Install dependencies**:
pip install -r requirements.txt

text

5. **(Optional) Get NVD API Key** for faster scanning:
   - Visit: https://nvd.nist.gov/developers/request-an-api-key
   - Create `.env` file in project root:
echo "NVD_API_KEY=your_api_key_here" > .env

text

## 📋 Usage

### 1. Scan Dependencies

Scan Python requirements
python -m src.api.cli scan-dependencies examples/sample_requirements.txt

Scan with JSON output
python -m src.api.cli scan-dependencies examples/sample_requirements.txt --format json

Scan with HTML report
python -m src.api.cli scan-dependencies examples/sample_requirements.txt --format html

Scan Node.js packages
python -m src.api.cli scan-dependencies examples/sample_package.json

text

### 2. Scan Source Code

Scan single file
python -m src.api.cli scan-code examples/sample_code.py

Scan entire directory
python -m src.api.cli scan-code /path/to/your/project

text

### 3. Full Comprehensive Scan

Scan dependencies + source code
python -m src.api.cli full-scan examples/sample_requirements.txt --scan-code -c

text

## 📊 Output Examples

### Console Output
🔒 Security Scan Report
─────────────────────────

📊 Scan Summary
┌──────────────────────┬───────┐
│ Metric │ Count │
├──────────────────────┼───────┤
│ Total Dependencies │ 9 │
│ Vulnerable │ 5 │
│ Safe │ 3 │
│ Unknown │ 1 │
└──────────────────────┴───────┘

⚠️ Vulnerability Severity
┌──────────┬───────┐
│ Severity │ Count │
├──────────┼───────┤
│ CRITICAL │ 2 │
│ HIGH │ 3 │
│ MEDIUM │ 1 │
└──────────┴───────┘

text

### Generated Files

Reports are saved to `data/reports/` directory:
- `security_report_YYYYMMDD_HHMMSS.json`
- `security_report_YYYYMMDD_HHMMSS.html`
- `security_report_YYYYMMDD_HHMMSS.xlsx`

## 🏗️ Project Structure

ai-security-analyzer/
├── src/
│ ├── core/ # Core scanning logic
│ │ ├── dependency_extractor.py
│ │ ├── cpe_mapper.py
│ │ ├── vulnerability_scanner.py
│ │ └── report_generator.py
│ ├── scanners/ # Static code analysis
│ │ └── static_code_scanner.py
│ ├── utils/ # Utilities
│ │ ├── nvd_client.py
│ │ ├── logger.py
│ │ └── config.py
│ └── api/ # CLI interface
│ └── cli.py
├── data/
│ ├── cve_cache/ # Cached CVE data
│ └── reports/ # Generated reports
├── examples/ # Sample files
└── requirements.txt # Dependencies

text

## 🔧 Configuration

Edit `src/utils/config.py` to customize:
- Cache duration
- Severity thresholds
- Vulnerability patterns
- Report formats

## 📈 Performance Tips

1. **Use NVD API Key**: Significantly faster scanning (50 req/30s vs 5 req/30s)
2. **Enable Caching**: CVE data cached for 7 days by default
3. **Batch Scanning**: Process multiple files in one session

## 🛠️ Troubleshooting

### Common Issues

**Issue**: `ModuleNotFoundError`
Solution: Ensure virtual environment is activated
source venv/bin/activate # or venv\Scripts\activate on Windows
pip install -r requirements.txt

text

**Issue**: Slow scanning
Solution: Get NVD API key and add to .env file
Without key: 5 requests/30s, With key: 50 requests/30s
text

**Issue**: No vulnerabilities found
This could mean:
1. Dependencies are actually safe
2. CPE mapping incomplete (check "unknown_dependencies")
3. NVD database doesn't have records for those versions
text

## 🚀 Future Enhancements

- Real-time vulnerability alerts
- Cloud-based monitoring dashboard
- Machine learning for pattern detection
- CI/CD pipeline integration
- Automated dependency updates
- Custom vulnerability rules

## 📄 License

MIT License - Feel free to use for personal and commercial projects

## 🤝 Contributing

Contributions welcome! Please submit pull requests or open issues.

## 📞 Support

For issues or questions, please open a GitHub issue or contact the maintainers.