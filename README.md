# WebPwn Lab

> ⚠️ **AUTHORIZED TESTING ONLY.** WebPwn Lab ships with a DVWA target in its docker-compose. Do not point it at any system you don't own or have written permission to test. See [LAB_ONLY_NOTICE.md](LAB_ONLY_NOTICE.md).

A focused web application vulnerability scanner that finds SQL injection, reflected/stored XSS, missing CSRF protection, and IDOR — against intentionally vulnerable lab targets like DVWA and OWASP Juice Shop.

![status](https://img.shields.io/badge/status-active-success) ![python](https://img.shields.io/badge/python-3.11-blue) ![lab--only](https://img.shields.io/badge/lab--only-yes-red)

## Features
- Scope guard (must allowlist target host)
- SQL injection: error-based + boolean-based
- XSS: reflected payload library with response verification
- CSRF: detects state-changing endpoints without anti-CSRF tokens
- IDOR: numeric ID parameter enumeration
- JSON report with PoC requests and remediation advice
- docker-compose ships with DVWA so you can demo without setup

## Architecture
```mermaid
flowchart LR
  target[Lab target<br>DVWA / Juice Shop] --> crawl[Crawler]
  crawl --> forms[Form Discovery]
  forms --> mods[Vuln Modules<br>SQLi, XSS, CSRF, IDOR]
  mods --> report[(Findings)]
  report --> json[JSON report]
```

## Quick start
```bash
docker compose up -d            # boots DVWA on :4280
python -m src.cli scan --target http://localhost:4280 --scope scope.yaml
```

## License
MIT
