"""
LLM client wrapper for AI-assisted triage.

Used by triage_report.py to get a first-pass "is this finding likely a
false positive" opinion from an LLM before a human reviews it. This is
advisory only — false_positive_reviewed is never set to True by this
client alone; a human must confirm.
"""

from __future__ import annotations

import logging
import os
from typing import Any

import httpx

from hawkpulse.core.models import Finding

logger = logging.getLogger("hawkpulse.integrations.llm_client")

_TRIAGE_SYSTEM_PROMPT = """You are assisting a security researcher in triaging
automated scan findings before they submit a bug bounty report. For each
finding, give a short assessment of whether it looks like a likely false
positive, and why. Be conservative: if uncertain, say so rather than
dismissing a finding. You are not making the final call — the researcher
reviews everything manually before submission."""


class LLMClient:
    def __init__(
        self,
        provider: str = "anthropic",
        model: str = "claude-sonnet-4-6",
        api_key_env: str = "ANTHROPIC_API_KEY",
    ) -> None:
        self.provider = provider
        self.model = model
        self.api_key = os.environ.get(api_key_env)
        if not self.api_key:
            logger.warning(
                "No API key found in env var %s — LLM-assisted triage will be skipped.",
                api_key_env,
            )

    async def _call_anthropic(self, prompt: str) -> str | None:
        if not self.api_key:
            return None

        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.post(
                "https://api.anthropic.com/v1/messages",
                headers={
                    "x-api-key": self.api_key,
                    "anthropic-version": "2023-06-01",
                    "content-type": "application/json",
                },
                json={
                    "model": self.model,
                    "max_tokens": 500,
                    "system": _TRIAGE_SYSTEM_PROMPT,
                    "messages": [{"role": "user", "content": prompt}],
                },
            )
            resp.raise_for_status()
            data: dict[str, Any] = resp.json()
            text_blocks = [b["text"] for b in data.get("content", []) if b.get("type") == "text"]
            return "\n".join(text_blocks) if text_blocks else None

    def _build_prompt(self, finding: Finding) -> str:
        return (
            f"Finding: {finding.title}\n"
            f"Severity: {finding.severity.value}\n"
            f"Host: {finding.host}\n"
            f"Endpoint: {finding.endpoint or 'N/A'}\n"
            f"Description: {finding.description}\n"
            f"Evidence: {finding.evidence or 'none recorded'}\n\n"
            f"Does this look like a likely false positive? Give a one-paragraph assessment."
        )

    async def assess_finding(self, finding: Finding) -> str | None:
        """Returns an advisory triage note, or None if no API key is configured."""
        prompt = self._build_prompt(finding)
        if self.provider == "anthropic":
            return await self._call_anthropic(prompt)
        logger.warning("Provider '%s' not implemented — skipping LLM triage", self.provider)
        return None

    async def assess_findings_batch(self, findings: list[Finding]) -> dict[str, str]:
        """Returns {finding.id: assessment_text} for findings an assessment was produced for."""
        results: dict[str, str] = {}
        for f in findings:
            assessment = await self.assess_finding(f)
            if assessment:
                results[f.id] = assessment
        return results
