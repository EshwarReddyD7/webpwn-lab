"""Core scanning logic — SQLi, XSS, CSRF, IDOR detection."""
from __future__ import annotations
import re
import httpx
from typing import Iterator
from .scope import Scope
from .payloads import SQLI_ERROR, SQL_ERROR_FINGERPRINTS, XSS_PAYLOADS


def detect_sqli(scope: Scope, url: str, param: str, base_value: str = "1") -> list[dict]:
    scope.require(url)
    findings: list[dict] = []
    for p in SQLI_ERROR:
        try:
            r = httpx.get(url, params={param: base_value + p}, timeout=5, follow_redirects=True)
        except Exception:
            continue
        body = r.text.lower()
        if any(fp in body for fp in SQL_ERROR_FINGERPRINTS):
            findings.append({
                "type": "sqli_error_based",
                "severity": "critical",
                "url": str(r.url), "param": param, "payload": p,
                "evidence": next(fp for fp in SQL_ERROR_FINGERPRINTS if fp in body),
                "remediation": "Use parameterized queries / prepared statements.",
            })
            break
    return findings


def detect_xss(scope: Scope, url: str, param: str) -> list[dict]:
    scope.require(url)
    findings: list[dict] = []
    for p in XSS_PAYLOADS:
        try:
            r = httpx.get(url, params={param: p}, timeout=5, follow_redirects=True)
        except Exception:
            continue
        # Reflected if our payload appears unescaped in response
        if p in r.text:
            findings.append({
                "type": "xss_reflected",
                "severity": "high",
                "url": str(r.url), "param": param, "payload": p,
                "remediation": "Context-aware output encoding; CSP header.",
            })
            break
    return findings


def detect_csrf(scope: Scope, html: str, url: str) -> list[dict]:
    scope.require(url)
    # State-changing form (POST) with no csrf-token-looking hidden input
    forms = re.findall(r"<form[^>]*method=['\"]?post['\"]?[^>]*>.*?</form>", html, re.I | re.S)
    findings = []
    for form in forms:
        has_token = bool(re.search(r"name=['\"]?(csrf|_token|authenticity_token|user_token)", form, re.I))
        if not has_token:
            findings.append({
                "type": "missing_csrf_token",
                "severity": "medium",
                "url": url,
                "snippet": form[:160],
                "remediation": "Add per-session anti-CSRF token + SameSite=strict cookies.",
            })
    return findings


def detect_idor(scope: Scope, url_template: str, param: str, low: int, high: int) -> list[dict]:
    """Trivial IDOR detection: response differs vs same when iterating ID."""
    scope.require(url_template)
    findings = []
    try:
        base = httpx.get(url_template, params={param: low}, timeout=5).text
        other = httpx.get(url_template, params={param: high}, timeout=5).text
    except Exception:
        return findings
    if base and other and base != other and len(other) > 20:
        findings.append({
            "type": "idor_candidate",
            "severity": "high",
            "url": url_template, "param": param,
            "evidence": f"Different content returned for {param}={low} vs {param}={high}.",
            "remediation": "Enforce server-side authorization checks on every record access.",
        })
    return findings
