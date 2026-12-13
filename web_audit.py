"""
Web audit module: directory/path bruteforce, SQLi/XSS probe delivery,
auth-flow and multi-tenancy boundary checks.

Every request in this module is gated by ScopeEngine.assert_authorized and
throttled by RateLimiter.acquire before it fires. Findings are emitted as
Finding objects for triage_report.py to consume.
"""

from __future__ import annotations

import json
import logging
import uuid
from pathlib import Path

import httpx

from hawkpulse.core.loader import WebAuditSettings
from hawkpulse.core.models import Finding, Host, Severity
from hawkpulse.core.rate_limiter import RateLimiter
from hawkpulse.core.scope import ScopeEngine

logger = logging.getLogger("hawkpulse.web_audit")


class WebAuditEngine:
    def __init__(
        self,
        scope: ScopeEngine,
        settings: WebAuditSettings,
        rate_limiter: RateLimiter,
    ) -> None:
        self.scope = scope
        self.settings = settings
        self.rate_limiter = rate_limiter
        self._sensitive_paths = self._load_lines(settings.sensitive_paths_file)
        self._sqli_probes = self._load_json(settings.sqli_probes_file)
        self._xss_contexts = self._load_json(settings.xss_contexts_file)

    @staticmethod
    def _load_lines(path: str) -> list[str]:
        p = Path(path)
        if not p.exists():
            logger.warning("File not found: %s", p)
            return []
        return [line.strip() for line in p.read_text().splitlines() if line.strip()]

    @staticmethod
    def _load_json(path: str) -> list[dict]:
        p = Path(path)
        if not p.exists():
            logger.warning("File not found: %s", p)
            return []
        return json.loads(p.read_text())

    def _new_finding_id(self) -> str:
        return f"HP-{uuid.uuid4().hex[:8]}"

    async def _get(self, client: httpx.AsyncClient, hostname: str, path: str) -> httpx.Response | None:
        self.scope.assert_authorized(hostname)
        await self.rate_limiter.acquire(hostname)
        try:
            return await client.get(path)
        except httpx.RequestError as exc:
            logger.debug("Request failed for %s: %s", path, exc)
            return None

    async def bruteforce_directories(self, host: Host) -> list[Finding]:
        """Probe sensitive_paths against the host, flag any 2xx/3xx hits."""
        if not self.scope.allows("allow_directory_bruteforce"):
            logger.info("Directory bruteforce disabled by rules_of_engagement — skipping")
            return []

        self.scope.assert_authorized(host.hostname)
        findings: list[Finding] = []
        base_url = f"https://{host.hostname}"

        async with httpx.AsyncClient(base_url=base_url, timeout=10, follow_redirects=False) as client:
            for path in self._sensitive_paths:
                resp = await self._get(client, host.hostname, path)
                if resp is None:
                    continue
                if resp.status_code < 400:
                    findings.append(
                        Finding(
                            id=self._new_finding_id(),
                            title=f"Accessible sensitive path: {path}",
                            severity=Severity.LOW,
                            host=host.hostname,
                            endpoint=path,
                            description=(
                                f"Path '{path}' returned HTTP {resp.status_code}, "
                                f"indicating it may be unintentionally exposed."
                            ),
                            evidence=f"GET {path} -> {resp.status_code}",
                            module="web_audit",
                        )
                    )
        return findings

    async def probe_injection_points(self, host: Host, endpoints: list[str]) -> list[Finding]:
        """
        Deliver SQLi/XSS probes against known endpoints (query params or
        form fields identified by prior recon/crawl). This only *detects*
        anomalous responses (error strings, reflected payloads) — it does
        not attempt exploitation beyond confirming the signal.
        """
        if not self.scope.allows("allow_active_scanning"):
            logger.info("Active scanning disabled by rules_of_engagement — skipping")
            return []

        self.scope.assert_authorized(host.hostname)
        findings: list[Finding] = []
        base_url = f"https://{host.hostname}"

        async with httpx.AsyncClient(base_url=base_url, timeout=10) as client:
            for endpoint in endpoints:
                for probe in self._sqli_probes:
                    payload = probe.get("payload", "")
                    error_signatures = probe.get("error_signatures", [])
                    resp = await self._get(client, host.hostname, f"{endpoint}?q={payload}")
                    if resp is None:
                        continue
                    body_lower = resp.text.lower()
                    if any(sig.lower() in body_lower for sig in error_signatures):
                        findings.append(
                            Finding(
                                id=self._new_finding_id(),
                                title=f"Possible SQL error disclosure at {endpoint}",
                                severity=Severity.HIGH,
                                host=host.hostname,
                                endpoint=endpoint,
                                description=(
                                    "Response contained a database error signature after "
                                    "an SQLi probe payload was submitted. Requires manual "
                                    "confirmation before reporting."
                                ),
                                evidence=f"payload={payload!r}",
                                module="web_audit",
                                false_positive_reviewed=False,
                            )
                        )

                for ctx in self._xss_contexts:
                    payload = ctx.get("payload", "")
                    resp = await self._get(client, host.hostname, f"{endpoint}?q={payload}")
                    if resp is not None and payload in resp.text:
                        findings.append(
                            Finding(
                                id=self._new_finding_id(),
                                title=f"Possible reflected XSS at {endpoint}",
                                severity=Severity.MEDIUM,
                                host=host.hostname,
                                endpoint=endpoint,
                                description=(
                                    "Payload was reflected unescaped in the response body. "
                                    "Requires manual confirmation of execution context "
                                    "before reporting."
                                ),
                                evidence=f"payload={payload!r}",
                                module="web_audit",
                                false_positive_reviewed=False,
                            )
                        )

        return findings

    async def check_multitenancy_boundary(
        self, host: Host, endpoint_template: str, tenant_ids: list[str]
    ) -> list[Finding]:
        """
        Conceptual IDOR / tenant-isolation check: request the same endpoint
        shape with different tenant identifiers using ONE authenticated
        session's credentials (supplied externally — this module does not
        manage auth) and flag any response that returns another tenant's
        data. Requires allow_authenticated_testing in rules_of_engagement.
        """
        if not self.scope.allows("allow_authenticated_testing"):
            logger.info("Authenticated testing disabled by rules_of_engagement — skipping")
            return []

        self.scope.assert_authorized(host.hostname)
        findings: list[Finding] = []
        base_url = f"https://{host.hostname}"

        async with httpx.AsyncClient(base_url=base_url, timeout=10) as client:
            for tenant_id in tenant_ids:
                endpoint = endpoint_template.format(tenant_id=tenant_id)
                resp = await self._get(client, host.hostname, endpoint)
                if resp is not None and resp.status_code == 200:
                    findings.append(
                        Finding(
                            id=self._new_finding_id(),
                            title=f"Tenant boundary response for tenant_id={tenant_id}",
                            severity=Severity.INFO,
                            host=host.hostname,
                            endpoint=endpoint,
                            description=(
                                "Logged for manual review: endpoint returned 200 for a "
                                "tenant id not belonging to the authenticated session. "
                                "Confirm response body does not contain foreign-tenant "
                                "data before escalating severity."
                            ),
                            module="web_audit",
                            false_positive_reviewed=False,
                        )
                    )
        return findings
