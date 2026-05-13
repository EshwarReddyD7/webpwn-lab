import json, sys
from .scope import Scope, ScopeError
from .scanner import detect_sqli, detect_xss, detect_csrf, detect_idor
import httpx


def main(argv):
    if len(argv) < 5 or argv[1] != "scan":
        print("usage: scan --target URL --scope scope.yaml")
        return 2
    target = argv[argv.index("--target") + 1]
    scope_path = argv[argv.index("--scope") + 1]
    try:
        scope = Scope.load(scope_path)
        scope.require(target)
    except ScopeError as e:
        print(f"REFUSED: {e}"); return 3
    findings = []
    findings += detect_sqli(scope, target, "id", "1")
    findings += detect_xss(scope, target, "q")
    try:
        body = httpx.get(target, timeout=5).text
        findings += detect_csrf(scope, body, target)
    except Exception: pass
    findings += detect_idor(scope, target, "id", 1, 9999)
    print(json.dumps({"findings": findings, "count": len(findings)}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
