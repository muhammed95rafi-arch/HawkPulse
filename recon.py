"""
Recon module: subdomain enumeration, DNS resolution, basic host fingerprint.

Every host this module discovers is checked against ScopeEngine before any
further module (web_audit, llm_audit) is allowed to touch it. Discovered
hosts that resolve outside scope are recorded with in_scope=False and
never queried further.
"""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path

import dns.asyncresolver
import httpx

from hawkpulse.core.loader import ReconSettings
from hawkpulse.core.models import Host
from hawkpulse.core.rate_limiter import RateLimiter
from hawkpulse.core.scope import ScopeEngine

logger = logging.getLogger("hawkpulse.recon")


class ReconEngine:
    def __init__(
        self,
        scope: ScopeEngine,
        settings: ReconSettings,
        rate_limiter: RateLimiter,
    ) -> None:
        self.scope = scope
        self.settings = settings
        self.rate_limiter = rate_limiter
        self._resolver = dns.asyncresolver.Resolver()
        self._resolver.nameservers = settings.dns_resolvers

    def _load_wordlist(self) -> list[str]:
        path = Path(self.settings.subdomain_wordlist)
        if not path.exists():
            logger.warning("Subdomain wordlist not found at %s", path)
            return []
        return [line.strip() for line in path.read_text().splitlines() if line.strip()]

    async def _resolve_host(self, hostname: str) -> Host | None:
        """Resolve a single hostname to A records. Returns None if NXDOMAIN."""
        try:
            answer = await self._resolver.resolve(hostname, "A")
            ips = [str(r) for r in answer]
        except Exception:
            return None

        verdict = self.scope.check(hostname)
        host = Host(
            hostname=hostname,
            ip_addresses=ips,
            discovered_via="dns_bruteforce",
            in_scope=(verdict.value == "in_scope"),
        )
        if not host.in_scope:
            logger.info("Discovered '%s' but scope verdict is '%s' — skipping further audit", hostname, verdict.value)
        return host

    async def enumerate_subdomains(self, base_domains: list[str]) -> list[Host]:
        """
        Brute-force subdomains for each base domain using the configured
        wordlist, resolving concurrently up to max_concurrent_resolutions.
        """
        words = self._load_wordlist()
        candidates = [f"{word}.{domain}" for domain in base_domains for word in words]
        candidates.extend(base_domains)  # also check the bare domains themselves

        semaphore = asyncio.Semaphore(self.settings.max_concurrent_resolutions)

        async def bounded_resolve(hostname: str) -> Host | None:
            async with semaphore:
                return await self._resolve_host(hostname)

        results = await asyncio.gather(*(bounded_resolve(c) for c in candidates))
        return [h for h in results if h is not None]

    async def fingerprint_host(self, host: Host) -> Host:
        """
        Issue a single lightweight HTTP(S) request to grab server header,
        title, and detect common tech stack signals. Only runs for hosts
        that already passed scope.assert_authorized upstream.
        """
        self.scope.assert_authorized(host.hostname)
        await self.rate_limiter.acquire(host.hostname)

        async with httpx.AsyncClient(
            timeout=self.settings.http_timeout_seconds, follow_redirects=False
        ) as client:
            for scheme in ("https", "http"):
                try:
                    resp = await client.get(f"{scheme}://{host.hostname}/")
                    server = resp.headers.get("server")
                    powered_by = resp.headers.get("x-powered-by")
                    if server:
                        host.technologies.append(f"server:{server}")
                    if powered_by:
                        host.technologies.append(f"x-powered-by:{powered_by}")
                    host.notes = f"{scheme} responded {resp.status_code}"
                    break
                except httpx.RequestError as exc:
                    logger.debug("Fingerprint request failed for %s via %s: %s", host.hostname, scheme, exc)
                    continue

        return host

    async def run(self, base_domains: list[str]) -> list[Host]:
        """Full recon pass: enumerate, then fingerprint only in-scope hosts."""
        discovered = await self.enumerate_subdomains(base_domains)
        in_scope_hosts = [h for h in discovered if h.in_scope]

        fingerprinted = await asyncio.gather(
            *(self.fingerprint_host(h) for h in in_scope_hosts)
        )
        out_of_scope_hosts = [h for h in discovered if not h.in_scope]
        return [*fingerprinted, *out_of_scope_hosts]
