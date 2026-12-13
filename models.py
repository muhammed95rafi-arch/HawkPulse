"""Shared data models used across all HawkPulse modules."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field, HttpUrl


class Severity(str, Enum):
    """Finding severity, aligned with common bounty triage scales."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ScopeEntry(BaseModel):
    """A single host entry from scope.json, in-scope or out-of-scope."""

    host: str
    type: str = "domain"
    notes: Optional[str] = None


class RulesOfEngagement(BaseModel):
    allow_subdomain_enumeration: bool = True
    allow_active_scanning: bool = False
    allow_directory_bruteforce: bool = False
    allow_authenticated_testing: bool = False
    max_requests_per_second: float = 2.0
    testing_window: str = "24/7"
    prohibited_techniques: list[str] = Field(default_factory=list)


class ScopeConfig(BaseModel):
    """Fully parsed scope.json."""

    engagement_name: str
    platform: str
    program_url: Optional[str] = None
    in_scope: list[ScopeEntry] = Field(default_factory=list)
    out_of_scope: list[ScopeEntry] = Field(default_factory=list)
    rules_of_engagement: RulesOfEngagement = Field(default_factory=RulesOfEngagement)


class Host(BaseModel):
    """A resolved or discovered host, tracked through recon -> audit -> report."""

    hostname: str
    ip_addresses: list[str] = Field(default_factory=list)
    discovered_via: str = "manual"
    discovered_at: datetime = Field(default_factory=datetime.utcnow)
    in_scope: bool = False
    open_ports: list[int] = Field(default_factory=list)
    technologies: list[str] = Field(default_factory=list)
    notes: Optional[str] = None


class Finding(BaseModel):
    """A single triaged finding, ready to feed into triage_report.py."""

    id: str
    title: str
    severity: Severity
    host: str
    endpoint: Optional[str] = None
    description: str
    evidence: Optional[str] = None
    cwe: Optional[str] = None
    cvss_vector: Optional[str] = None
    remediation: Optional[str] = None
    module: str = "unknown"
    discovered_at: datetime = Field(default_factory=datetime.utcnow)
    false_positive_reviewed: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)


class RequestLogEntry(BaseModel):
    """One outbound HTTP request, written to soc_telemetry for audit trail."""

    timestamp: datetime = Field(default_factory=datetime.utcnow)
    method: str
    url: str
    status_code: Optional[int] = None
    response_time_ms: Optional[float] = None
    module: str = "unknown"
    scope_verdict: str = "unknown"
