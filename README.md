# AI-Powered Code Security & Dependency Risk Analyzer

An AI-powered security analysis platform that identifies vulnerabilities in source code and project dependencies. The system combines static code analysis, dependency vulnerability scanning using the National Vulnerability Database (NVD), and Large Language Model (LLM)-based analysis to help developers understand security risks and potential remediation strategies.

The project consists of a Python Flask backend and a React frontend, providing both command-line and web-based interfaces for security scanning.

---

## 🚀 Features

- **Dependency Vulnerability Scanning:** Analyzes project dependencies and identifies known vulnerabilities using NVD data and Common Platform Enumeration (CPE) mapping.
- **Static Code Analysis:** Scans source code using vulnerability patterns, pattern matching, AST-based analysis where supported, and taint analysis.
- **Multiple Scan Modes:** Supports dependency scanning, source-code scanning, and full project scanning.
- **CVSS-Based Risk Assessment:** Evaluates identified vulnerabilities using CVSS severity information.
- **AI-Powered Analysis:** Integrates Groq LLM APIs to generate vulnerability explanations, summaries, and remediation suggestions.
- **Real-Time Scan Progress:** Uses Server-Sent Events (SSE) to stream scanning progress to the frontend.
- **Interactive Dashboard:** Displays scan statistics, vulnerability information, severity distribution, and analysis results.
- **Report Generation:** Supports exporting scan results in multiple formats through the CLI and web interface.
- **Command-Line Interface:** Provides CLI commands for running security scans without using the web interface.
- **Performance Optimization:** Uses caching and parallel scanning components to improve the scanning workflow.

---

## 🛠️ Technologies Used

### Backend
- Python
- Flask
- REST API
- NVD API
- Groq LLM API
- Tree-sitter
- Static Code Analysis
- AST Analysis
- Taint Analysis

### Frontend
- React.js
- JavaScript
- HTML5
- CSS3
- Axios
- React Router
- React Icons
- React Toastify

### Security & Analysis
- Common Vulnerabilities and Exposures (CVE)
- Common Platform Enumeration (CPE)
- Common Vulnerability Scoring System (CVSS)
- National Vulnerability Database (NVD)
- Pattern Matching
- Dependency Analysis
- Large Language Models (LLMs)

---

## 🏗️ System Architecture

The application follows a frontend-backend architecture in which the React frontend communicates with the Flask backend through REST APIs.

The backend processes scan requests and coordinates dependency analysis, static code scanning, vulnerability assessment, and AI-powered explanations.

```text
                 ┌──────────────────────────┐
                 │      React Frontend      │
                 │                          │
                 │  Dashboard / Scanner     │
                 │  Results / Reports       │
                 └────────────┬─────────────┘
                              │
                              │ REST API / SSE
                              ▼
                 ┌──────────────────────────┐
                 │       Flask Backend      │
                 │                          │
                 │    API & CLI Services    │
                 └────────────┬─────────────┘
                              │
               ┌──────────────┴──────────────┐
               │                             │
               ▼                             ▼
    ┌──────────────────────┐      ┌──────────────────────┐
    │  Dependency Scanner  │      │   Code Scanner       │
    │                      │      │                      │
    │ Dependency Extraction│      │ Pattern Matching     │
    │ CPE Mapping          │      │ AST-Based Analysis   │
    │ NVD Vulnerability DB │      │ Taint Analysis       │
    │ CVSS Assessment      │      │ Confidence Scoring   │
    └──────────┬───────────┘      └──────────┬───────────┘
               │                             │
               └──────────────┬──────────────┘
                              ▼
                 ┌──────────────────────────┐
                 │    AI-Powered Analyzer  │
                 │                          │
                 │ Vulnerability Summary   │
                 │ Remediation Suggestions │
                 └──────────────────────────┘
```

---

## 📂 Project Structure

```text
AI-Powered-Code-Security-Dependency-Risk-Analyzer/
│
├── ai-security-analyzer/
│   │
│   ├── src/
│   │   ├── ai/
│   │   │   └── llm_analyzer.py
│   │   │
│   │   ├── api/
│   │   │   ├── app.py
│   │   │   ├── cli.py
│   │   │   ├── routes.py
│   │   │   ├── stream_handler.py
│   │   │   └── utils.py
│   │   │
│   │   ├── core/
│   │   │   ├── cpe_mapper.py
│   │   │   ├── dependency_extractor.py
│   │   │   ├── report_generator.py
│   │   │   └── vulnerability_scanner.py
│   │   │
│   │   ├── scanners/
│   │   │   ├── cache_manager.py
│   │   │   ├── confidence_scorer.py
│   │   │   ├── enhanced_patterns.py
│   │   │   ├── enhanced_static_scanner.py
│   │   │   ├── parallel_scanner.py
│   │   │   ├── pattern_matcher.py
│   │   │   ├── static_code_scanner.py
│   │   │   ├── taint_analyzer.py
│   │   │   └── vulnerability_patterns.py
│   │   │
│   │   └── utils/
│   │       ├── config.py
│   │       ├── logger.py
│   │       └── nvd_client.py
│   │
│   ├── tests/
│   │   ├── test_dependency_extractor.py
│   │   ├── test_taint_analyzer.py
│   │   └── test_vulnerability_scanner.py
│   │
│   ├── .env.example
│   ├── requirements.txt
│   ├── run_server.py
│   ├── setup.py
│   └── README.md
│
├── ai-security-analyzer-frontend/
│   │
│   ├── public/
│   ├── src/
│   │   ├── components/
│   │   ├── pages/
│   │   ├── services/
│   │   ├── styles/
│   │   └── utils/
│   │
│   └── package.json
│
└── README.md
```

---

## ⚙️ Installation and Setup

### Prerequisites

Make sure the following tools are installed:

- Python 3.8 or above
- Node.js and npm
- Git
- NVD API Key
- Groq API Key

### 1. Clone the Repository

```bash
git clone https://github.com/NithinKumarHS/AI-Powered-Code-Security-Dependency-Risk-Analyzer.git

cd AI-Powered-Code-Security-Dependency-Risk-Analyzer
```

### 2. Backend Setup

Navigate to the backend directory:

```bash
cd ai-security-analyzer
```

Create and activate a virtual environment:

**Windows:**

```bash
python -m venv venv
venv\Scripts\activate
```

**Linux / macOS:**

```bash
python3 -m venv venv
source venv/bin/activate
```

Install the required Python dependencies:

```bash
pip install -r requirements.txt
```

### 3. Environment Configuration

Create a `.env` file using the provided example:

```bash
cp .env.example .env
```

Configure the required environment variables:

```env
NVD_API_KEY=your_nvd_api_key
GROQ_API_KEY=your_groq_api_key

FLASK_ENV=development
PORT=5000
SECRET_KEY=your_secret_key
UPLOAD_FOLDER=uploads
```

Replace the placeholder values with your actual API keys and configuration.

### 4. Run the Backend

Start the Flask server:

```bash
python run_server.py
```

### 5. Frontend Setup

Open another terminal and navigate to the frontend directory:

```bash
cd ai-security-analyzer-frontend
```

Install the frontend dependencies:

```bash
npm install
```

Start the React development server using the start script configured in `package.json`:

```bash
npm start
```

The frontend and backend should now be running.

---

## 💻 Usage

The application provides three scanning modes:

### 1. Dependency Scan

- Upload a supported dependency manifest file.
- Extract project dependencies.
- Map dependencies to their corresponding CPE identifiers.
- Retrieve known vulnerabilities using NVD data.
- Evaluate vulnerability severity using CVSS information.

### 2. Source Code Scan

- Upload supported source-code files.
- Analyze the source code using static analysis techniques.
- Identify potential security vulnerabilities through pattern matching and taint analysis.
- Review the detected security issues and their severity.

### 3. Full Project Scan

- Run dependency and source-code analysis as part of a combined scanning workflow.
- Review the identified dependency and code vulnerabilities.
- View AI-generated vulnerability explanations and remediation suggestions.

### Command-Line Interface

The backend also provides a command-line interface for running scans.

After installing the project using its setup configuration, use the following command to view available CLI options:

```bash
security-analyzer --help
```

The CLI supports dependency scanning, code scanning, and full scanning workflows, with report output options including console, JSON, HTML, and Excel.

---

## 📸 Screenshots

### Dashboard

<!-- Add your dashboard screenshot here -->

![Dashboard](images/Dashboard.png)

### Scan Page

<!-- Add your scan page screenshot here -->

![Scan Page](images/ScanPage.png)

### Vulnerability Analysis Results

<!-- Add your vulnerability results screenshot here -->

![Vulnerability Results](images/AnalysisResult.png)

### AI-Powered Analysis

<!-- Add your AI analysis screenshot here -->

![AI Analysis](images/AI_Analysis.png)

---

## 🔍 Supported Analysis

The project supports dependency analysis and source-code scanning across multiple file types.

### Dependency Manifest Files

Examples include:

- `requirements.txt`
- `package.json`
- `pom.xml`
- `Gemfile`

### Source Code Files

The scanning workflow supports source files with extensions including:

- Python (`.py`)
- JavaScript (`.js`, `.jsx`)
- TypeScript (`.ts`, `.tsx`)
- Java (`.java`)
- PHP (`.php`)
- Go (`.go`)
- Ruby (`.rb`)
- C (`.c`)
- C++ (`.cpp`)
- C# (`.cs`)

The analysis techniques available may vary depending on the language and scanner implementation.

---

## 🧪 Testing

The backend includes tests for important analysis components:

- Dependency extraction
- Taint analysis
- Vulnerability scanning

Run the tests from the backend directory using:

```bash
pytest
```

---

## 🔮 Future Enhancements

- Expand vulnerability detection and language-specific analysis capabilities.
- Improve dependency-to-CPE mapping coverage.
- Enhance vulnerability prioritization and remediation recommendations.
- Extend reporting and analysis capabilities.
- Improve the overall scanning experience and frontend visualization.

---

## 👨‍💻 Author

**Nithin Kumar H S**

- GitHub: [NithinKumarHS](https://github.com/NithinKumarHS)
- LinkedIn: [Nithin Kumar H S](https://www.linkedin.com/in/nithinkumarhs/)

---

## ⭐ Support

If you find this project useful, consider giving the repository a star ⭐ on GitHub!
