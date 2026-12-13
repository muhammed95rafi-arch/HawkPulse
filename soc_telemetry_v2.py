"""
Alternate SOC telemetry analyzer (v2), kept separate from
modules/soc_telemetry.py. Parses auth-failure and web access log lines
to detect brute force, password spraying, and traffic spikes, and can
optionally enrich source IPs against AbuseIPDB / VirusTotal.

Imports point to the _v2 core file (models_v2.SeverityTier/TelemetryAlert)
since that is the version that defines these class names.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from pathlib import Path
import re
from typing import Any

import httpx

from hawkpulse.core.models_v2 import SeverityTier, TelemetryAlert


class SOCTelemetryAnalyzer:
    def __init__(
        self,
        abuseipdb_key: str | None = None,
        virustotal_key: str | None = None,
        brute_force_threshold: int = 8,
        spray_user_threshold: int = 5,
        spike_req_threshold: int = 100,
    ) -> None:
        self.abuseipdb_key = abuseipdb_key
        self.virustotal_key = virustotal_key
        self.brute_force_threshold = brute_force_threshold
        self.spray_user_threshold = spray_user_threshold
        self.spike_req_threshold = spike_req_threshold

    async def check_ip_reputation(self, ip: str) -> dict[str, Any]:
        result: dict[str, Any] = {"ip": ip, "abuseipdb": None, "virustotal": None}
        async with httpx.AsyncClient(timeout=10.0) as client:
            if self.abuseipdb_key:
                r = await client.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    params={"ipAddress": ip, "maxAgeInDays": 90},
                    headers={"Key": self.abuseipdb_key, "Accept": "application/json"},
                )
                if r.status_code == 200:
                    result["abuseipdb"] = r.json().get("data")

            if self.virustotal_key:
                r = await client.get(
                    f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                    headers={"x-apikey": self.virustotal_key},
                )
                if r.status_code == 200:
                    stats = (
                        r.json()
                        .get("data", {})
                        .get("attributes", {})
                        .get("last_analysis_stats")
                    )
                    result["virustotal"] = stats
        return result

    def analyze_log_file(self, log_path: str | Path) -> list[TelemetryAlert]:
        alerts: list[TelemetryAlert] = []
        path = Path(log_path)
        if not path.exists():
            return alerts

        failed_by_ip: dict[str, int] = defaultdict(int)
        users_per_ip: dict[str, set[str]] = defaultdict(set)
        reqs_per_ip: dict[str, int] = defaultdict(int)

        # Matches common auth failure lines (e.g., SSH / PAM) and web access lines
        auth_fail_re = re.compile(
            r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
        )
        web_log_re = re.compile(r"^(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+\S+\s+\[[^\]]+\]\s+\"[^\"]+\"\s+(?P<status>\d{3})")

        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            m_auth = auth_fail_re.search(line)
            if m_auth:
                ip = m_auth.group("ip")
                user = m_auth.group("user")
                failed_by_ip[ip] += 1
                users_per_ip[ip].add(user)
                continue

            m_web = web_log_re.match(line)
            if m_web:
                ip = m_web.group("ip")
                status = int(m_web.group("status"))
                reqs_per_ip[ip] += 1
                if status in (401, 403):
                    failed_by_ip[ip] += 1

        for ip, count in failed_by_ip.items():
            distinct_users = len(users_per_ip[ip])
            if distinct_users >= self.spray_user_threshold and count >= self.spray_user_threshold:
                alerts.append(
                    TelemetryAlert(
                        alert_type="PASSWORD_SPRAYING",
                        source_ip=ip,
                        severity=SeverityTier.P2,
                        summary=f"Potential password spraying from {ip} across {distinct_users} accounts ({count} failures).",
                        indicators={"failed_attempts": count, "distinct_users": sorted(users_per_ip[ip])[:25]},
                    )
                )
            elif count >= self.brute_force_threshold:
                alerts.append(
                    TelemetryAlert(
                        alert_type="BRUTE_FORCE_ATTEMPT",
                        source_ip=ip,
                        severity=SeverityTier.P2,
                        summary=f"High authentication failure volume ({count}) from {ip}.",
                        indicators={"failed_attempts": count, "target_users": sorted(users_per_ip[ip])[:10]},
                    )
                )

        for ip, total_reqs in reqs_per_ip.items():
            if total_reqs >= self.spike_req_threshold:
                alerts.append(
                    TelemetryAlert(
                        alert_type="TRAFFIC_SPIKE",
                        source_ip=ip,
                        severity=SeverityTier.P3,
                        summary=f"Anomalous request volume ({total_reqs} requests) observed from {ip}.",
                        indicators={"total_requests": total_reqs},
                    )
                )

        return alerts
