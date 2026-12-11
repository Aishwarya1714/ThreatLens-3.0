
# 🛡️ ThreatLens 3.0

### Security Threat Investigation & Risk Assessment Platform

![Python](https://img.shields.io/badge/Python-3.12-blue)
![Django](https://img.shields.io/badge/Django-5.2-darkgreen)
![SQLite](https://img.shields.io/badge/Database-SQLite-blue)
![Status](https://img.shields.io/badge/Status-Working_Prototype-success)

## 📌 Project Overview

ThreatLens 3.0 is a cybersecurity investigation platform designed to inspect suspicious files, URLs and QR codes using static analysis and explainable, rule-based risk assessment.

The application provides a Security Operations Center (SOC)-inspired dashboard, investigation history, security recommendations and downloadable PDF reports.

## 🖥️ Security Dashboard

![Dashboard](screenshots/Dashboard.png)

## 🚀 Key Features

- Static file analysis
- SHA-256, SHA-1 and MD5 hash generation
- File entropy and signature inspection
- Suspicious URL analysis
- QR code extraction and inspection
- Explainable risk scoring
- Optional VirusTotal hash reputation lookup
- Investigation history
- PDF security report generation
- SOC-inspired dashboard

## 🔍 Application Demonstration

### File Analysis

Inspect file metadata, hashes, entropy and potential security indicators without executing uploaded files.

![File Analysis](screenshots/File%20Analysis.png)

### URL Analysis

Identify suspicious URL characteristics without contacting the destination.

![URL Analysis](screenshots/URL%20analysis.png)

### Threat Assessment

Review security indicators, risk scores and recommended actions.

![Threat Assessment](screenshots/Threat.png)

### QR Security

Extract and inspect embedded URLs from QR code images without opening the destination.

![QR Analysis](screenshots/QR%20analysis.png)

### Security Report

Generate downloadable PDF reports containing investigation findings and risk assessments.

![PDF Report](screenshots/PDF%20report.png)

## 🛠️ Technology Stack

| Component | Technology |
|---|---|
| Programming Language | Python |
| Backend | Django |
| Frontend | HTML, CSS |
| Database | SQLite |
| Threat Intelligence | VirusTotal API (optional) |
| Security Analysis | Static and heuristic analysis |
| Version Control | Git and GitHub |

## ⚙️ Installation

Clone the repository:

```bash
git clone https://github.com/Aishwarya1714/ThreatLens-3.0.git
cd ThreatLens-3.0
```

Run the following commands in Windows PowerShell:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe manage.py migrate
.\.venv\Scripts\python.exe manage.py runserver
```

Open the application locally:

http://127.0.0.1:8000/

## 🔐 Optional VirusTotal Integration

Set your API key as an environment variable before starting the server:

```powershell
$env:VT_API_KEY = 'your-api-key'
```

Only the SHA-256 hash is submitted when the optional lookup is selected. Never publish your actual API key.

## 📊 Investigation Workflow

1. Submit a file, URL or QR code.
2. Extract relevant security indicators.
3. Apply heuristic risk assessment rules.
4. Display the risk score and evidence.
5. Store the investigation results.
6. Generate a downloadable PDF report.

## ⚠️ Security Limitations

ThreatLens is an educational cybersecurity prototype, not a replacement for commercial antivirus or enterprise security solutions.

- Risk scores are heuristic assessments, not malware probabilities.
- A low-risk result does not guarantee safety.
- Uploaded files are not executed.
- URL destinations are not contacted during static inspection.
- The application is intended for local use.
- Do not submit confidential or sensitive data.

## 🔮 Future Enhancements

- YARA-based file inspection
- Advanced threat intelligence integration
- MITRE ATT&CK mapping
- Role-based access control
- Enhanced security analytics
- AI-assisted threat investigation

## 👩‍💻 Author

**Aishwarya G**

Cybersecurity Student | Python | Application Security | Threat Analysis

- GitHub: https://github.com/Aishwarya1714
- LinkedIn: https://www.linkedin.com/in/aishwarya-g-637001335/

---

*ThreatLens 3.0 — Inspect. Analyze. Investigate.*