"""
Alternate data model set (pydantic version), kept separate from
core/models.py. Mirrors the P1-P5 severity tier scheme, TargetHost,
Finding (with CVSS fields) and TelemetryAlert.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class SeverityTier(str, Enum):
    P1 = "P1"  # Critical
    P2 = "P2"  # High
    P3 = "P3"  # Medium
    P4 = "P4"  # Low
    P5 = "P5"  # Informational


class TargetHost(BaseModel):
    host: str
    ip: Optional[str] = None
    alive: bool = False
    status_code: Optional[int] = None
    title: Optional[str] = None
    technologies: list[str] = Field(default_factory=list)
    open_ports: list[dict[str, Any]] = Field(default_factory=list)
    source: str = "unknown"


class Finding(BaseModel):
    title: str
    module: str
    target: str
    category: str
    severity: SeverityTier
    cvss_score: float
    cvss_vector: str
    confidence: str  # High | Medium | Low
    evidence: str
    remediation: str
    metadata: dict[str, Any] = Field(default_factory=dict)
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


class TelemetryAlert(BaseModel):
    alert_type: str
    source_ip: Optional[str] = None
    severity: SeverityTier
    summary: str
    indicators: dict[str, Any] = Field(default_factory=dict)
