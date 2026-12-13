"""Loads and validates settings.yaml and scope.json into typed models."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from hawkpulse.core.models import ScopeConfig


class RateLimitSettings(BaseModel):
    requests_per_second: float = 2.0
    burst: int = 5
    per_host: bool = True


class ReconSettings(BaseModel):
    subdomain_wordlist: str = "data/wordlists/common_subdomains.txt"
    dns_resolvers: list[str] = Field(default_factory=lambda: ["1.1.1.1", "8.8.8.8"])
    max_concurrent_resolutions: int = 20
    http_timeout_seconds: int = 10


class WebAuditSettings(BaseModel):
    sensitive_paths_file: str = "data/payloads/sensitive_paths.txt"
    sqli_probes_file: str = "data/payloads/sqli_probes.json"
    xss_contexts_file: str = "data/payloads/xss_contexts.json"
    max_crawl_depth: int = 3
    follow_redirects_in_scope_only: bool = True


class LLMAuditSettings(BaseModel):
    enabled: bool = False
    probes_file: str = "data/payloads/llm_injection_probes.json"


class SocTelemetrySettings(BaseModel):
    enabled: bool = True
    log_dir: str = "outputs/telemetry"
    log_level: str = "INFO"


class ReportingSettings(BaseModel):
    output_dir: str = "outputs/reports"
    format: str = "markdown"


class EngagementSettings(BaseModel):
    name: str
    platform: str
    scope_file: str


class Settings(BaseModel):
    engagement: EngagementSettings
    rate_limit: RateLimitSettings = Field(default_factory=RateLimitSettings)
    recon: ReconSettings = Field(default_factory=ReconSettings)
    web_audit: WebAuditSettings = Field(default_factory=WebAuditSettings)
    llm_audit: LLMAuditSettings = Field(default_factory=LLMAuditSettings)
    soc_telemetry: SocTelemetrySettings = Field(default_factory=SocTelemetrySettings)
    reporting: ReportingSettings = Field(default_factory=ReportingSettings)
    integrations: dict[str, Any] = Field(default_factory=dict)


def load_settings(path: str | Path) -> Settings:
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(
            f"Settings file not found at {path}. "
            f"Copy config/settings.example.yaml to config/settings.yaml first."
        )
    raw = yaml.safe_load(path.read_text())
    return Settings.model_validate(raw)


def load_scope(path: str | Path) -> ScopeConfig:
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(
            f"Scope file not found at {path}. "
            f"Copy config/scope.example.json to config/scope.json and fill in "
            f"ONLY hosts you are explicitly authorized to test."
        )
    raw = json.loads(path.read_text())
    return ScopeConfig.model_validate(raw)
