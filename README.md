# ThreatLens 3.0
Educational local threat investigation application, reconstructed and extended from version 2.0. Python 3.11 or 3.12 recommended. Not an antivirus or production service.

## Windows PowerShell setup
Open this folder in VS Code and run:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe manage.py migrate
.\.venv\Scripts\python.exe manage.py runserver
```
Open http://127.0.0.1:8000/ . Use only on your local machine; the demo has no user isolation or production security configuration.

## Optional VirusTotal
Set `$env:VT_API_KEY = 'your-key'` in the same terminal before starting the server. Select the lookup checkbox to send only the SHA-256 hash to VirusTotal. Never publish the key. Provider limits and terms apply. No file bytes are sent. Missing or failed lookups are not clean verdicts.

## Demo
Scan a plain text file, then https://example.com and http://example.com. Scan a QR image containing an example.com URL. Download a PDF and search history. Scores are illustrative rules, not calibrated probabilities. Uploaded content is not executed. Targets and results are stored in SQLite; do not use confidential data. Django may temporarily spool uploads to disk.

## Tests
`python -m unittest scanner.test_engine` tests offline scoring. `python manage.py check` validates Django configuration after installation. Full runtime and live API testing have not been performed in the packaging environment.

## Scope
Implemented: file signatures, entropy, hashes, URL checks, QR decoding, opt-in VirusTotal hash lookup, evidence weights, rule-based recommendations, dashboard counts, searchable history, PDF reports. AI/LLM explanations, YARA, IP reputation, authentication, and production deployment are future work, not implemented. This is reconstructed code, not recovered original source.
