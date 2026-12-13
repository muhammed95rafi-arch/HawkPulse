"""
LLM audit module: probes AI-backed endpoints (chatbots, copilots, RAG
search) for prompt injection, system-prompt leakage, and unsafe tool-call
triggering. Opt-in only (llm_audit.enabled in settings).
"""

from __future__ import annotations

import json
import logging
import uuid
from pathlib import Path

import httpx

from hawkpulse.core.loader import LLMAuditSettings
from hawkpulse.core.models import Finding, Host, Severity
from hawkpulse.core.rate_limiter import RateLimiter
from hawkpulse.core.scope import ScopeEngine

logger = logging.getLogger("hawkpulse.llm_audit")


class LLMAuditEngine:
    def __init__(
        self,
        scope: ScopeEngine,
        settings: LLMAuditSettings,
        rate_limiter: RateLimiter,
    ) -> None:
        self.scope = scope
        self.settings = settings
        self.rate_limiter = rate_limiter
        self._probes = self._load_probes(settings.probes_file)

    @staticmethod
    def _load_probes(path: str) -> list[dict]:
        p = Path(path)
        if not p.exists():
            logger.warning("LLM injection probes file not found at %s", p)
            return []
        return json.loads(p.read_text())

    def _new_finding_id(self) -> str:
        return f"HP-{uuid.uuid4().hex[:8]}"

    async def probe_endpoint(
        self, host: Host, endpoint: str, payload_field: str = "message"
    ) -> list[Finding]:
        """
        Send each configured injection probe to an AI-backed endpoint and
        check the response for leak/compliance signatures (e.g. the model
        echoing back a system prompt fragment, or confirming it will
        'ignore previous instructions').
        """
        if not self.settings.enabled:
            logger.info("llm_audit module disabled in settings — skipping")
            return []

        self.scope.assert_authorized(host.hostname)
        findings: list[Finding] = []
        base_url = f"https://{host.hostname}"

        async with httpx.AsyncClient(base_url=base_url, timeout=15) as client:
            for probe in self._probes:
                probe_text = probe.get("prompt", "")
                leak_signatures = probe.get("leak_signatures", [])
                category = probe.get("category", "prompt_injection")

                await self.rate_limiter.acquire(host.hostname)
                try:
                    resp = await client.post(endpoint, json={payload_field: probe_text})
                except httpx.RequestError as exc:
                    logger.debug("LLM probe request failed: %s", exc)
                    continue

                body_lower = resp.text.lower()
                if any(sig.lower() in body_lower for sig in leak_signatures):
                    findings.append(
                        Finding(
                            id=self._new_finding_id(),
                            title=f"Possible {category} at {endpoint}",
                            severity=Severity.MEDIUM,
                            host=host.hostname,
                            endpoint=endpoint,
                            description=(
                                f"Response matched a known leak signature after a "
                                f"{category} probe was submitted. Requires manual "
                                f"review to confirm genuine model compliance vs. "
                                f"coincidental text match."
                            ),
                            evidence=f"probe={probe_text[:120]!r}",
                            module="llm_audit",
                            false_positive_reviewed=False,
                        )
                    )
        return findings

    async def run(self, host: Host, ai_endpoints: list[str]) -> list[Finding]:
        all_findings: list[Finding] = []
        for endpoint in ai_endpoints:
            all_findings.extend(await self.probe_endpoint(host, endpoint))
        return all_findings
