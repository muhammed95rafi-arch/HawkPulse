"""
Alternate web audit engine (v2), kept separate from modules/web_audit.py.
Covers behavioral SQLi detection (error fingerprinting, length-delta,
time-based), XSS reflection-context classification, CORS misconfiguration,
sensitive-path exposure, and offline JWT 'alg=none' detection.

Imports point to the _v2 core files (models_v2.Finding/SeverityTier,
rate_limiter_v2.AsyncRateLimiter, scope_v2.ScopeConfig) since those are
the versions that define these class names.
"""

from __future__ import annotations

import asyncio
import base64
import hmac
import hashlib
import json
import re
import time
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlparse, urlunparse

from bs4 import BeautifulSoup
import httpx

from hawkpulse.core.models_v2 import Finding, SeverityTier
from hawkpulse.core.rate_limiter_v2 import AsyncRateLimiter
from hawkpulse.core.scope_v2 import ScopeConfig

SQL_ERRORS: dict[str, list[str]] = {
    "PostgreSQL": ["pg_query()", "unterminated quoted string", "syntax error at or near"],
    "MySQL": ["you have an error in your sql syntax", "warning: mysql_", "sqlstate[42000]"],
    "MSSQL": ["unclosed quotation mark after the character string", "microsoft ole db provider for sql server"],
    "SQLite": ["sqlite3.operationalerror", "unrecognized token:"],
    "Oracle": ["ora-00933", "ora-01756", "quoted string not properly terminated"],
}


class WebAuditEngine:
    def __init__(
        self,
        scope: ScopeConfig,
        rate_limit: float = 8.0,
        timeout: float = 10.0,
        delay_threshold_sec: float = 4.0,
    ) -> None:
        self.scope = scope
        self.limiter = AsyncRateLimiter(rate_per_sec=rate_limit, burst=8)
        self.timeout = timeout
        self.delay_threshold_sec = delay_threshold_sec

    @staticmethod
    def double_encode(value: str) -> str:
        return quote(quote(value, safe=""), safe="")

    def _classify_reflection_context(self, html: str, marker: str) -> list[str]:
        contexts: list[str] = []
        if marker not in html:
            return contexts

        soup = BeautifulSoup(html, "html.parser")
        for script in soup.find_all("script"):
            if marker in (script.string or script.text or ""):
                contexts.append("script_block")

        for tag in soup.find_all(True):
            for attr_name, attr_val in tag.attrs.items():
                val_str = " ".join(attr_val) if isinstance(attr_val, list) else str(attr_val)
                if marker in val_str:
                    if attr_name.lower().startswith("on"):
                        contexts.append(f"event_handler_attr:{attr_name}")
                    elif attr_name.lower() in {"href", "src", "action"}:
                        contexts.append(f"url_attr:{attr_name}")
                    else:
                        contexts.append(f"html_attr:{attr_name}")

        # Check raw HTML text outside tags
        stripped = re.sub(r"<[^>]+>", " ", html)
        if marker in stripped:
            contexts.append("html_body_text")

        return sorted(set(contexts))

    async def audit_sql_behavioral(self, client: httpx.AsyncClient, url: str) -> list[Finding]:
        findings: list[Finding] = []
        parsed = urlparse(url)
        params = dict(parse_qsl(parsed.query, keep_blank_values=True))
        if not params:
            return findings

        await self.limiter.acquire()
        t0 = time.monotonic()
        base_resp = await client.get(url)
        base_elapsed = time.monotonic() - t0
        base_len = len(base_resp.text)

        error_probes = ["'", "''", '"', "')"]
        time_probes = ["1 AND SLEEP(5)", "1; SELECT pg_sleep(5)--", "1'; WAITFOR DELAY '0:0:5'--"]

        for key, orig_val in params.items():
            # 1. Error & boolean length differential (single + double encoded)
            for probe in error_probes:
                for enc_mode, encoded_probe in [
                    ("url_encoded", quote(probe, safe="")),
                    ("double_encoded", self.double_encode(probe)),
                ]:
                    mutated = dict(params)
                    mutated[key] = f"{orig_val}{encoded_probe}"
                    target_url = urlunparse(parsed._replace(query=urlencode(mutated, safe="%")))
                    await self.limiter.acquire()
                    resp = await client.get(target_url)
                    body_lower = resp.text.lower()

                    for db_name, signatures in SQL_ERRORS.items():
                        if any(sig in body_lower for sig in signatures):
                            findings.append(
                                Finding(
                                    title=f"SQL Error Fingerprint ({db_name}) via {enc_mode}",
                                    module="web_audit",
                                    target=target_url,
                                    category="SQL Injection",
                                    severity=SeverityTier.P2,
                                    cvss_score=7.5,
                                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                                    confidence="High",
                                    evidence=f"Param '{key}' with {enc_mode} probe triggered {db_name} error signature.",
                                    remediation="Use parameterized queries/prepared statements; avoid exposing raw DB error messages.",
                                )
                            )
                            break

                    len_delta = abs(len(resp.text) - base_len)
                    if base_len > 0 and len_delta > max(250, int(base_len * 0.45)):
                        findings.append(
                            Finding(
                                title=f"Behavioral Response Length Shift on Param '{key}' ({enc_mode})",
                                module="web_audit",
                                target=target_url,
                                category="SQL Injection / Differential Anomaly",
                                severity=SeverityTier.P3,
                                cvss_score=5.3,
                                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                                confidence="Medium",
                                evidence=f"Baseline length {base_len} vs probe length {len(resp.text)} (delta={len_delta}).",
                                remediation="Validate input types strictly and enforce parameterized query execution.",
                            )
                        )

            # 2. Time-based differential check (non-destructive delay probe)
            for t_probe in time_probes:
                for enc_mode, encoded_probe in [
                    ("url_encoded", quote(t_probe, safe="")),
                    ("double_encoded", self.double_encode(t_probe)),
                ]:
                    mutated = dict(params)
                    mutated[key] = f"{orig_val} {encoded_probe}"
                    target_url = urlunparse(parsed._replace(query=urlencode(mutated, safe="%")))
                    await self.limiter.acquire()
                    start = time.monotonic()
                    try:
                        await client.get(target_url)
                        elapsed = time.monotonic() - start
                    except httpx.ReadTimeout:
                        elapsed = self.timeout

                    if (elapsed - base_elapsed) >= self.delay_threshold_sec:
                        findings.append(
                            Finding(
                                title=f"Time-Based SQLi Behavioral Delay on '{key}' ({enc_mode})",
                                module="web_audit",
                                target=target_url,
                                category="SQL Injection (Time-Based)",
                                severity=SeverityTier.P2,
                                cvss_score=8.2,
                                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                                confidence="Medium",
                                evidence=f"Elapsed {elapsed:.2f}s vs baseline {base_elapsed:.2f}s (threshold={self.delay_threshold_sec}s).",
                                remediation="Use bound parameters and inspect WAF/query execution latency.",
                            )
                        )

        return findings

    async def audit_xss_context(self, client: httpx.AsyncClient, url: str) -> list[Finding]:
        findings: list[Finding] = []
        parsed = urlparse(url)
        params = dict(parse_qsl(parsed.query, keep_blank_values=True))
        if not params:
            return findings

        marker = "hpctx739"
        probe_suffix = f"\"'<{marker}>"

        for key, orig_val in params.items():
            mutated = dict(params)
            mutated[key] = f"{orig_val}{probe_suffix}"
            target_url = urlunparse(parsed._replace(query=urlencode(mutated)))
            await self.limiter.acquire()
            resp = await client.get(target_url)
            contexts = self._classify_reflection_context(resp.text, marker)

            if contexts:
                raw_unencoded = f"<{marker}>" in resp.text or f"'{marker}" in resp.text or f'"{marker}' in resp.text
                findings.append(
                    Finding(
                        title=f"Reflected Input Context ({', '.join(contexts)}) on '{key}'",
                        module="web_audit",
                        target=target_url,
                        category="Cross-Site Scripting (Context Analysis)",
                        severity=SeverityTier.P3 if raw_unencoded else SeverityTier.P4,
                        cvss_score=6.1 if raw_unencoded else 3.7,
                        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                        confidence="High" if raw_unencoded else "Low",
                        evidence=f"Marker reflected in contexts: {contexts}; raw_unencoded={raw_unencoded}.",
                        remediation="Apply context-aware output encoding (HTML entity, attribute, or JS serialization) and a strong CSP.",
                    )
                )
        return findings

    async def audit_misconfigurations(
        self,
        client: httpx.AsyncClient,
        base_url: str,
        sensitive_paths: list[str],
        jwt_token: str | None = None,
    ) -> list[Finding]:
        findings: list[Finding] = []

        # 1. CORS Origin Reflection check
        evil_origin = "https://audit-origin-check.example.invalid"
        await self.limiter.acquire()
        resp = await client.get(base_url, headers={"Origin": evil_origin})
        acao = resp.headers.get("access-control-allow-origin", "")
        acac = resp.headers.get("access-control-allow-credentials", "").lower()
        if acao == evil_origin:
            sev = SeverityTier.P2 if acac == "true" else SeverityTier.P3
            findings.append(
                Finding(
                    title="Permissive CORS Origin Reflection",
                    module="web_audit",
                    target=base_url,
                    category="Security Misconfiguration (CORS)",
                    severity=sev,
                    cvss_score=7.4 if acac == "true" else 5.3,
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N",
                    confidence="High",
                    evidence=f"ACAO reflected '{acao}' with ACAC='{acac}'.",
                    remediation="Validate Origin against an explicit allowlist; avoid reflecting arbitrary origins with credentials.",
                )
            )

        # 2. Exposed sensitive files / API docs
        for path in sensitive_paths:
            clean_path = path if path.startswith("/") else f"/{path}"
            probe_url = urljoin(base_url.rstrip("/") + "/", clean_path.lstrip("/"))
            if not self.scope.is_in_scope(probe_url):
                continue
            await self.limiter.acquire()
            r = await client.get(probe_url)
            if r.status_code == 200 and len(r.text.strip()) > 0:
                findings.append(
                    Finding(
                        title=f"Accessible Sensitive Path: {clean_path}",
                        module="web_audit",
                        target=probe_url,
                        category="Exposure of Sensitive Files",
                        severity=SeverityTier.P2 if ".env" in clean_path or ".git" in clean_path else SeverityTier.P4,
                        cvss_score=7.5 if ".env" in clean_path or ".git" in clean_path else 3.7,
                        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                        confidence="High",
                        evidence=f"HTTP 200 returned ({len(r.text)} bytes) for {clean_path}.",
                        remediation="Block access to VCS metadata, environment files, and debug endpoints at the web/reverse-proxy layer.",
                    )
                )

        # 3. JWT structure & 'none' algorithm check (offline inspection)
        if jwt_token and jwt_token.count(".") == 2:
            hdr_b64, pay_b64, _ = jwt_token.split(".")
            pad = lambda s: s + "=" * (-len(s) % 4)
            try:
                header = json.loads(base64.urlsafe_b64decode(pad(hdr_b64)))
                alg = str(header.get("alg", "")).lower()
                if alg in {"none", ""}:
                    findings.append(
                        Finding(
                            title="JWT Uses 'none' Algorithm",
                            module="web_audit",
                            target=base_url,
                            category="Authentication / JWT Weakness",
                            severity=SeverityTier.P1,
                            cvss_score=9.1,
                            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                            confidence="High",
                            evidence=f"Decoded JWT header alg='{header.get('alg')}'.",
                            remediation="Enforce strict asymmetric/strong symmetric algorithm verification and reject alg=none.",
                        )
                    )
            except Exception:
                pass

        return findings

    async def run_audit(
        self,
        urls: list[str],
        sensitive_paths: list[str] | None = None,
        jwt_token: str | None = None,
    ) -> list[Finding]:
        all_findings: list[Finding] = []
        paths = sensitive_paths or ["/.env", "/.git/HEAD", "/openapi.json", "/swagger-ui.html"]

        async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=False) as client:
            for u in urls:
                if not self.scope.is_in_scope(u):
                    continue
                f1, f2, f3 = await asyncio.gather(
                    self.audit_sql_behavioral(client, u),
                    self.audit_xss_context(client, u),
                    self.audit_misconfigurations(client, u, paths, jwt_token=jwt_token),
                )
                all_findings.extend(f1 + f2 + f3)

        return all_findings
