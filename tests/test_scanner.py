import pytest
import threading
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

from src.scope import Scope, ScopeError
from src.scanner import detect_sqli, detect_xss, detect_csrf, detect_idor


class VulnHandler(BaseHTTPRequestHandler):
    def log_message(self, *a, **k): pass
    def do_GET(self):
        q = parse_qs(urlparse(self.path).query)
        idv = (q.get("id") or [""])[0]
        qv = (q.get("q") or [""])[0]
        body = f"<html><body>You searched for {qv}<form method='POST'><input name='msg'></form>"
        if "'" in idv or '"' in idv:
            body += "<br>You have an error in your SQL syntax"
        body += f"<br>ID={idv} record-XYZ-{int(idv) if idv.isdigit() else 0}"
        self.send_response(200); self.send_header("Content-Type", "text/html")
        self.end_headers(); self.wfile.write(body.encode())


@pytest.fixture(scope="module")
def server():
    srv = HTTPServer(("127.0.0.1", 0), VulnHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
    port = srv.server_address[1]
    yield f"http://127.0.0.1:{port}/"
    srv.shutdown()


def test_scope_refuses_out_of_scope():
    with pytest.raises(ScopeError):
        Scope(["localhost"]).require("https://example.com/")


def test_detect_sqli(server):
    s = Scope(["127.0.0.1"])
    f = detect_sqli(s, server, "id")
    assert any(x["type"] == "sqli_error_based" for x in f)


def test_detect_xss(server):
    s = Scope(["127.0.0.1"])
    f = detect_xss(s, server, "q")
    assert any(x["type"] == "xss_reflected" for x in f)


def test_detect_csrf_on_post_form_without_token():
    s = Scope(["127.0.0.1"])
    html = "<form method='POST'><input name='msg'></form>"
    f = detect_csrf(s, html, "http://127.0.0.1/")
    assert any(x["type"] == "missing_csrf_token" for x in f)


def test_detect_idor(server):
    s = Scope(["127.0.0.1"])
    f = detect_idor(s, server, "id", 1, 999)
    assert any(x["type"] == "idor_candidate" for x in f)
