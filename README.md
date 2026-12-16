
# PhishGuard-AI

### Intelligent Phishing Email Detection & Threat Intelligence Platform

PhishGuard-AI is a cybersecurity project designed to analyze email messages, identify potentially malicious indicators, assess phishing risk, and provide an overview of suspicious activity through a security dashboard.

The platform combines email parsing, URL inspection, suspicious content detection, risk scoring, sender history analysis, and SQLite-based reporting.

> **Project status:** Active development
> **Version:** 1.1.0
> **License:** MIT

---

## Overview

Phishing remains a common attack vector used to deceive users into revealing sensitive information, clicking malicious links, or interacting with fraudulent offers.

PhishGuard-AI provides an automated analysis workflow that examines `.eml` files and identifies potentially suspicious characteristics.

The project includes a FastAPI backend, a web-based security dashboard, and a SQLite database for storing and aggregating analysis results.


## Application Screenshots

### Security Dashboard

Overview of email analysis statistics and system activity.

![PhishGuard-AI Security Dashboard](docs/screenshots/dashboard.png)

### Email Analysis — HIGH Risk

Detailed phishing analysis showing risk assessment, sender reputation, suspicious URLs, content patterns, and detected indicators.

![PhishGuard-AI Email Analysis](docs/screenshots/email-analysis.png)

### Threat Intelligence Overview

Aggregated suspicious indicators, threat metrics, and daily activity.

![PhishGuard-AI Threat Intelligence](docs/screenshots/threat-intelligence-overview.png)

### Sender Reputation & Recurrence

Historical sender analysis, recurrence, and risk classifications.

![PhishGuard-AI Sender Intelligence](docs/screenshots/sender-intelligence.png)

### Analysis History

Searchable and filterable analysis records with risk classifications and pagination.

![PhishGuard-AI Analysis History](docs/screenshots/analysis-history.png)

---

## Key Features

### Email Analysis

- Upload and analyze `.eml` email files.
- Extract sender, recipient, subject, date, message body, and URLs.
- Preview parsed email information through the dashboard.
- Enforce a maximum upload size of 5 MB.
- Store completed analysis results in SQLite.

### URL Analysis

Identify potentially suspicious URL characteristics, including:

- IP addresses used instead of domain names.
- Insecure HTTP connections.
- Known URL shortening services.
- Punycode domains.

### Suspicious Content Detection

Analyze email text for suspicious language patterns associated with:

- Urgency and pressure tactics.
- Account suspension and restriction threats.
- Credential and password requests.
- Suspicious offers.
- Prize and lottery scams.
- Financial scams.
- Reward scams.

### Risk Assessment

Combine URL and content indicators into a risk score.

The current classification thresholds are:

| Risk Level | Score |
|---|---:|
| LOW | 0–19 |
| MEDIUM | 20–49 |
| HIGH | 50–100 |

The risk assessment also considers previous HIGH-risk analyses associated with the sender, adding a reputation component to the evaluation.

### Sender Reputation

- Retrieve previous analyses associated with an email sender.
- Identify recurring senders.
- Track previous HIGH-risk classifications.
- Include sender history in risk assessment.

### Security Dashboard

Monitor analysis activity through a web-based dashboard displaying:

- Total email analyses.
- HIGH-risk detections.
- MEDIUM-risk detections.
- LOW-risk classifications.

### Threat Intelligence Center

Aggregate information from previously analyzed emails, including:

- Unique suspicious URLs.
- Suspicious URL occurrence counts.
- Detection indicators associated with URLs.
- Senders with HIGH-risk analysis history.
- Daily analysis activity over the last 14 calendar days.

**Note:** Threat Intelligence currently aggregates information collected by the application. It does not use external threat intelligence feeds.

### Analysis History

- Persistent SQLite-based analysis history.
- Search by sender or email subject.
- Filter by risk level.
- Server-side pagination.
- Configurable page sizes: 5, 10, 25, and 50 records.
- Detailed analysis review.

---

## Architecture

PhishGuard-AI follows a modular architecture separating the user interface, API, analysis components, and data persistence.

```text
                  USER
                   |
                   v
          FRONTEND DASHBOARD
          HTML / CSS / JavaScript
                   |
                   v
              FASTAPI API
                   |
          +--------+--------+
          |                 |
          v                 v
     EMAIL ANALYSIS    RISK ASSESSMENT
          |                 |
     +----+----+       +----+------+
     |    |    |       |           |
     v    v    v       v           v
   Email URL Content  Indicators Sender
   Parser Analysis Analysis Scoring History
          |                 |
          +--------+--------+
                   |
                   v
               SQLITE
                   |
          +--------+--------+
          |        |        |
          v        v        v
       Dashboard History Threat
         Stats           Intelligence
```

## Technology Stack

| Component | Technology |
|---|---|
| Backend | Python |
| API Framework | FastAPI |
| API Server | Uvicorn |
| Frontend | HTML5, CSS3, JavaScript |
| Database | SQLite |
| Testing | pytest |
| Email Parsing | Python email package |

---

## Project Structure

```text
PhishGuard-AI/
|
|-- backend/
|   |-- app/
|   |   |-- main.py
|   |   |-- email_analyzer.py
|   |   |-- url_analyzer.py
|   |   |-- content_analyzer.py
|   |   |-- phishing_analyzer.py
|   |   |-- risk_analyzer.py
|   |   |-- database.py
|   |   |-- __init__.py
|   |
|   |-- tests/
|       |-- test_email_analyzer.py
|       |-- test_url_analyzer.py
|       |-- test_content_analyzer.py
|       |-- test_phishing_analyzer.py
|       |-- test_risk_analyzer.py
|       |-- test_suspicious_email.py
|       |-- test_threat_intelligence.py
|       |-- *.eml
|
|-- frontend/
|   |-- index.html
|   |-- style.css
|   |-- script.js
|
|-- docs/
|   |-- screenshots/
|       |-- dashboard.png
|       |-- email-analysis.png
|       |-- threat-intelligence-overview.png
|       |-- sender-intelligence.png
|       |-- analysis-history.png
|
|-- requirements.txt
|-- README.md
|-- LICENSE
|-- .gitignore
```
---

## Getting Started

### Prerequisites

- Python 3.13 (development and testing environment).
- pip.
- Git.

### 1. Clone the repository

```bash
git clone https://github.com/joaoalfama/PhishGuard-AI.git

cd PhishGuard-AI
```

### 2. Create a virtual environment

```bash
python3 -m venv .venv
```

### 3. Activate the virtual environment

**macOS / Linux:**

```bash
source .venv/bin/activate
```

**Windows PowerShell:**

```powershell
.venv\Scripts\Activate.ps1
```

### 4. Install dependencies

```bash
python -m pip install -r requirements.txt
```

### 5. Start the backend

From the project root:

```bash
uvicorn backend.app.main:app --reload
```

The API will be available at:

```text
http://127.0.0.1:8000
```

Interactive API documentation:

```text
http://127.0.0.1:8000/docs
```

### 6. Start the frontend

Open a second terminal, activate the virtual environment, and run:

```bash
python -m http.server 5501 --bind 127.0.0.1 --directory frontend
```

Open the dashboard:

```text
http://127.0.0.1:5501/
```

The SQLite database is initialized automatically by the backend and stored locally under `backend/phishguard.db`.

---

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/` | API status |
| POST | `/analyze-email` | Analyze an uploaded `.eml` file |
| GET | `/stats` | Dashboard statistics |
| GET | `/analysis-history` | Search, filter, and paginate analysis records |
| GET | `/threat-intelligence` | Aggregated threat intelligence |

### Example: Analyze an Email

```bash
curl -X POST \
  http://127.0.0.1:8000/analyze-email \
  -F "file=@backend/tests/sample_email.eml"
```

The endpoint returns structured JSON containing extracted email information, URL analysis, content analysis, risk assessment, and database information.

---

## Testing

The project uses pytest for automated testing.

Run the complete test suite:

```bash
python -m pytest -v
```

The current development test suite contains **24 automated tests**, covering:

- Email parsing.
- URL analysis.
- Suspicious content detection.
- Phishing analysis.
- Risk calculation.
- Sender history and reputation.
- Threat intelligence aggregation.
- Empty database behavior.

---

## Security Considerations & Limitations

PhishGuard-AI is an educational and portfolio project under active development.

The current implementation uses rule-based indicators, pattern matching, and heuristic risk scoring. It does not currently implement a trained machine learning model.

Additional limitations:

- No external threat intelligence feed integration.
- No DNS, WHOIS, or domain reputation lookup.
- No SPF, DKIM, or DMARC authentication validation.
- No user authentication or authorization.
- No production rate limiting.
- Risk classifications may produce false positives or false negatives.

The application should only be used in a controlled development environment with test emails or appropriately sanitized samples.

It is not a replacement for a production email security gateway or professional threat detection platform.

---

## Future Improvements

Potential development directions include:

- External threat intelligence integrations.
- Domain and IP reputation analysis.
- SPF, DKIM, and DMARC validation.
- Machine learning-assisted phishing classification.
- Authentication and role-based access control.
- API rate limiting and additional security hardening.
- Automated CI testing with GitHub Actions.
- Improved reporting and analysis export capabilities.

---

## License

This project is distributed under the MIT License. See the [LICENSE](LICENSE) file for details.

---

## Author

**João Alfama**

GitHub: [@joaoalfama](https://github.com/joaoalfama)

PhishGuard-AI is part of a cybersecurity engineering portfolio focused on practical security analysis, Python development, API engineering, and threat intelligence.
