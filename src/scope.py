"""Scope guard for web targets — refuses anything not in allowlist."""
from __future__ import annotations
import yaml
from urllib.parse import urlparse


class ScopeError(Exception): pass


class Scope:
    def __init__(self, hosts: list[str]):
        if not hosts:
            raise ScopeError("Scope is empty — refusing to scan.")
        self.hosts = {h.lower() for h in hosts}

    @classmethod
    def load(cls, path: str) -> "Scope":
        with open(path) as f:
            return cls((yaml.safe_load(f) or {}).get("allowlist") or [])

    def require(self, url: str) -> None:
        host = (urlparse(url).hostname or "").lower()
        if host not in self.hosts:
            raise ScopeError(f"Host {host!r} not in scope. Refusing.")
