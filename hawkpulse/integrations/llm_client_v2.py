"""
Alternate LLM client (v2), kept separate from integrations/llm_client.py.
Multi-provider report synthesizer (Ollama local, Gemini, Claude) used to
generate a natural-language summary from a prompt built out of collected
findings. Returns None if the provider is "none" or its API key is
missing, so callers should treat the summary as optional/advisory.
"""

from __future__ import annotations

import os
from typing import Literal

import httpx


class LLMReportSynthesizer:
    def __init__(
        self,
        provider: Literal["none", "ollama", "gemini", "claude"] = "none",
        model: str | None = None,
        ollama_url: str = "http://localhost:11434",
    ) -> None:
        self.provider = provider
        self.model = model
        self.ollama_url = ollama_url.rstrip("/")

    async def summarize(self, prompt: str) -> str | None:
        if self.provider == "none":
            return None

        async with httpx.AsyncClient(timeout=45.0) as client:
            if self.provider == "ollama":
                r = await client.post(
                    f"{self.ollama_url}/api/generate",
                    json={"model": self.model or "llama3.1", "prompt": prompt, "stream": False},
                )
                if r.status_code == 200:
                    return r.json().get("response", "").strip()

            elif self.provider == "gemini":
                api_key = os.getenv("GEMINI_API_KEY", "")
                if not api_key:
                    return None
                model_name = self.model or "gemini-2.5-flash"
                r = await client.post(
                    f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent",
                    params={"key": api_key},
                    json={"contents": [{"parts": [{"text": prompt}]}]},
                )
                if r.status_code == 200:
                    cands = r.json().get("candidates", [])
                    if cands:
                        parts = cands[0].get("content", {}).get("parts", [])
                        return "".join(p.get("text", "") for p in parts).strip()

            elif self.provider == "claude":
                api_key = os.getenv("ANTHROPIC_API_KEY", "")
                if not api_key:
                    return None
                r = await client.post(
                    "https://api.anthropic.com/v1/messages",
                    headers={
                        "x-api-key": api_key,
                        "anthropic-version": "2023-06-01",
                        "content-type": "application/json",
                    },
                    json={
                        "model": self.model or "claude-3-7-sonnet-20250219",
                        "max_tokens": 1200,
                        "messages": [{"role": "user", "content": prompt}],
                    },
                )
                if r.status_code == 200:
                    blocks = r.json().get("content", [])
                    return "\n".join(b.get("text", "") for b in blocks if b.get("type") == "text").strip()

        return None
