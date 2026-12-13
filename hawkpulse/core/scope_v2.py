"""
Alternate scope engine (v2), kept separate from core/scope.py. Adds CIDR
and IP-based scope rules plus an explicit authorized_engagement gate on
top of domain allow/deny matching.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse


@dataclass
class ScopeConfig:
    allowed_domains: list[str] = field(default_factory=list)
    excluded_domains: list[str] = field(default_factory=list)
    allowed_cidrs: list[str] = field(default_factory=list)
    excluded_ips: list[str] = field(default_factory=list)
    authorized_engagement: bool = False

    @classmethod
    def from_file(cls, path: str | Path) -> ScopeConfig:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            allowed_domains=[d.lower().strip() for d in raw.get("allowed_domains", [])],
            excluded_domains=[d.lower().strip() for d in raw.get("excluded_domains", [])],
            allowed_cidrs=raw.get("allowed_cidrs", []),
            excluded_ips=raw.get("excluded_ips", []),
            authorized_engagement=bool(raw.get("authorized_engagement", False)),
        )

    @staticmethod
    def extract_host(target: str) -> str:
        if "://" in target:
            parsed = urlparse(target)
            return (parsed.hostname or "").lower().strip(".")
        return target.split("/")[0].split(":")[0].lower().strip(".")

    def is_in_scope(self, target: str) -> bool:
        if not self.authorized_engagement:
            return False

        host = self.extract_host(target)
        if not host:
            return False

        # Check IP / CIDR rules first
        try:
            ip_obj = ipaddress.ip_address(host)
            if str(ip_obj) in self.excluded_ips:
                return False
            for cidr in self.allowed_cidrs:
                if ip_obj in ipaddress.ip_network(cidr, strict=False):
                    return True
            return False
        except ValueError:
            pass

        # Explicit exclusions win
        for excl in self.excluded_domains:
            if host == excl or fnmatch.fnmatch(host, excl):
                return False

        # Allowed domains / wildcards (e.g., "*.example.com" or "example.com")
        for rule in self.allowed_domains:
            clean_rule = rule.lstrip("*.")
            if fnmatch.fnmatch(host, rule) or host == clean_rule or host.endswith(f".{clean_rule}"):
                return True

        return False

    def assert_in_scope(self, target: str) -> None:
        if not self.is_in_scope(target):
            raise PermissionError(f"Target '{target}' is outside authorized scope or engagement flag is false.")
