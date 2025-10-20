# 🔍 Security Scanner API

A modular Flask-based security scanner that performs comprehensive web application security testing.

## 🚀 Features

- **Headers Analysis** - Check for security headers and best practices
- **XSS Scanner** - Detect Cross-Site Scripting vulnerabilities
- **SQL Injection Scanner** - Find SQL injection points
- **Directory Bruster** - Discover hidden files and directories
- **Full Security Scan** - Comprehensive all-in-one security assessment

## 🛠️ Installation

1. **Clone the repository**
   ```bash
   git clone <repository-url>
   cd scanner-project

python -m venv venv

.\venv\Scripts\activate

pip install -r requirements.txt

python app.py

Health Check
GET / - Service status

Individual Scans
POST /api/scan/xss - XSS vulnerability scan

POST /api/scan/sqli - SQL injection scan

POST /api/scan/dirbuster - Directory discovery

POST /api/analyze/headers - Security headers analysis

Comprehensive Scan
POST /api/scan/full - Run all security scans

## Example Request
curl -X POST http://127.0.0.1:5000/api/scan/full \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com", "timeout": 10}'


scanner-project/
├── app.py                 # Flask application
├── requirements.txt       # Python dependencies
├── modules/              # Scanner modules
│   ├── __init__.py
│   ├── xss.py           # XSS scanner
│   ├── sqli.py          # SQL injection scanner
│   ├── dirbuster.py     # Directory bruster
│   └── headers.py       # Headers analyzer
├── payloads/            # Attack payloads
│   ├── xss.txt
│   └── sqli.txt
├── wordlists/           # Directory wordlists
│   └── common_dirs.txt
└── README.md




Run your server:
```bash
python app.py

## testing

$body = @{
    url = "https://httpbin.org"
    timeout = 10
} | ConvertTo-Json

Invoke-RestMethod -Uri "http://127.0.0.1:5000/api/scan/full" -Method Post -Body $body -ContentType "application/json"


