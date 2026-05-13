"""WebPwn Lab GUI — run a vuln scan on a lab target. AUTHORIZED USE ONLY.

Run:  streamlit run gui.py
"""
import streamlit as st
import sys, os
sys.path.insert(0, os.path.dirname(__file__))
from src.scope import Scope, ScopeError
from src.scanner import detect_sqli, detect_xss, detect_csrf, detect_idor
import httpx

st.set_page_config(page_title="WebPwn Lab", page_icon="🐛", layout="wide")
st.title("WebPwn Lab")
st.error("⚠️ AUTHORIZED LAB TESTING ONLY — DVWA / Juice Shop / your own VMs", icon="⚠️")

with st.sidebar:
    st.header("Scan settings")
    target = st.text_input("Target URL", "http://127.0.0.1/")
    scope_str = st.text_area("Scope allowlist (hosts, one per line)", "127.0.0.1\nlocalhost\ndvwa.local")
    param_id = st.text_input("SQLi/IDOR parameter", "id")
    param_q = st.text_input("XSS parameter", "q")
    run = st.button("Run scan", type="primary")

if run:
    try:
        scope = Scope([s.strip() for s in scope_str.splitlines() if s.strip()])
        scope.require(target)
    except ScopeError as e:
        st.error(f"REFUSED: {e}")
        st.stop()

    findings = []
    with st.spinner("Probing SQLi..."):
        findings += detect_sqli(scope, target, param_id, "1")
    with st.spinner("Probing XSS..."):
        findings += detect_xss(scope, target, param_q)
    with st.spinner("Probing CSRF..."):
        try:
            body = httpx.get(target, timeout=5).text
            findings += detect_csrf(scope, body, target)
        except Exception as e:
            st.warning(f"CSRF probe skipped: {e}")
    with st.spinner("Probing IDOR..."):
        findings += detect_idor(scope, target, param_id, 1, 9999)

    if not findings:
        st.success("No vulnerabilities detected.")
    else:
        st.error(f"{len(findings)} finding(s) — review below")
        sev_color = {"critical":"🟥","high":"🟧","medium":"🟦","low":"⬜"}
        for f in findings:
            with st.container(border=True):
                st.markdown(f"### {sev_color.get(f['severity'],'')} {f['type']} _(`{f['severity']}`)_")
                if "url" in f: st.code(f["url"])
                if "payload" in f: st.write(f"**Payload:** `{f['payload']}`")
                if "evidence" in f: st.write(f"**Evidence:** {f['evidence']}")
                st.info(f"**Fix:** {f.get('remediation','-')}")
