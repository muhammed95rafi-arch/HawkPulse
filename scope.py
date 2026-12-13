"""
Scope enforcement engine.

This is the single gate every module must call before issuing a request,
resolving a subdomain, or recording a finding. Denylist (out_of_scope)
always wins over allowlist (in_scope), and unknown hosts are rejected by
default (fail closed, not fail open).
"""

from __future__ import annotations

from enum import Enum

import tldextract

from hawkpulse.core.models import ScopeConfig, ScopeEntry


class ScopeVerdict(str, Enum):
    IN_SCOPE = "in_scope"
    OUT_OF_SCOPE = "out_of_scope"
    UNKNOWN = "unknown"  # not listed anywhere -> treated as not authorized


class ScopeViolation(Exception):
    """Raised when a module attempts an action against a non-in-scope host."""


class ScopeEngine:
    """
    Wraps a parsed ScopeConfig and answers: is this host authorized.

    Matching rules:
    - Exact hostname match wins first.
    - A scope entry may be a bare domain ("example.com") which also
      matches all subdomains ("foo.example.com") unless that subdomain
      has its own, more specific out_of_scope entry.
    - out_of_scope always takes priority over in_scope on a tie.
    """

    def __init__(self, config: ScopeConfig) -> None:
        self.config = config
        self._in_scope_hosts = {e.host.lower() for e in config.in_scope}
        self._out_of_scope_hosts = {e.host.lower() for e in config.out_of_scope}

    @classmethod
    def from_file(cls, path: str) -> "ScopeEngine":
        from hawkpulse.core.loader import load_scope

        return cls(load_scope(path))

    def _matches(self, hostname: str, scope_set: set[str]) -> bool:
        hostname = hostname.lower().strip()
        if hostname in scope_set:
            return True
        # Allow bare-domain entries to cover subdomains, e.g. "example.com"
        # covers "staging.example.com" but not the other way around.
        extracted = tldextract.extract(hostname)
        registered_domain = f"{extracted.domain}.{extracted.suffix}"
        for entry in scope_set:
            if hostname.endswith(f".{entry}") or hostname == entry:
                return True
        return False

    def check(self, hostname: str) -> ScopeVerdict:
        hostname = hostname.lower().strip()
        if self._matches(hostname, self._out_of_scope_hosts):
            return ScopeVerdict.OUT_OF_SCOPE
        if self._matches(hostname, self._in_scope_hosts):
            return ScopeVerdict.IN_SCOPE
        return ScopeVerdict.UNKNOWN

    def is_authorized(self, hostname: str) -> bool:
        return self.check(hostname) == ScopeVerdict.IN_SCOPE

    def assert_authorized(self, hostname: str) -> None:
        """Raise ScopeViolation unless hostname is explicitly in scope."""
        verdict = self.check(hostname)
        if verdict != ScopeVerdict.IN_SCOPE:
            raise ScopeViolation(
                f"Refusing action against '{hostname}': scope verdict is "
                f"'{verdict.value}'. Only hosts explicitly listed in "
                f"in_scope are authorized."
            )

    def filter_in_scope(self, hostnames: list[str]) -> list[str]:
        """Convenience helper: keep only hosts that pass assert_authorized."""
        return [h for h in hostnames if self.is_authorized(h)]

    def allows(self, technique: str) -> bool:
        """
        Check a rules_of_engagement flag by name, e.g.
        engine.allows("allow_directory_bruteforce").
        """
        return bool(getattr(self.config.rules_of_engagement, technique, False))
