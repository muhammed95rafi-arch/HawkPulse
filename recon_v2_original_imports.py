"""
Same as recon_v2.py, but with the import paths exactly as originally
pasted (pointing to core/models.py, core/rate_limiter.py, core/scope.py
instead of the _v2 files). This will raise ImportError unless those
base files are updated to include TargetHost / AsyncRateLimiter /
ScopeConfig, since those classes currently only exist in the _v2 files.
"""

from __future__ import annotations

import asyncio
import shutil
import socket
import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import urljoin

import httpx

from hawkpulse.core.models import TargetHost
from hawkpulse.core.rate_limiter import AsyncRateLimiter
from hawkpulse.core.scope import ScopeConfig


class ReconOrchestrator:
    def __init__(
        self,
        scope: ScopeConfig,
        rate_limit: float = 15.0,
        concurrency: int = 25,
        timeout: float = 8.0,
    ) -> None:
        self.scope = scope
        self.limiter = AsyncRateLimiter(rate_per_sec=rate_limit, burst=concurrency)
        self.concurrency = concurrency
        self.timeout = timeout

    async def _run_cmd(self, args: list[str], cmd_timeout: float = 120.0) -> tuple[int, str, str]:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=cmd_timeout)
            return proc.returncode or 0, stdout.decode(errors="ignore"), stderr.decode(errors="ignore")
        except asyncio.TimeoutError:
            proc.kill()
            return -1, "", "Command timed out"

    async def enumerate_subdomains(
        self, root_domain: str, fallback_wordlist: list[str] | None = None
    ) -> list[str]:
        clean_domain = self.scope.extract_host(root_domain)
        self.scope.assert_in_scope(clean_domain)
        discovered: set[str] = {clean_domain}

        if shutil.which("subfinder"):
            rc, out, _ = await self._run_cmd(["subfinder", "-d", clean_domain, "-silent"])
            if rc == 0:
                for line in out.splitlines():
                    sub = line.strip().lower()
                    if sub and self.scope.is_in_scope(sub):
                        discovered.add(sub)
        elif shutil.which("assetfinder"):
            rc, out, _ = await self._run_cmd(["assetfinder", "--subs-only", clean_domain])
            if rc == 0:
                for line in out.splitlines():
                    sub = line.strip().lower()
                    if sub and self.scope.is_in_scope(sub):
                        discovered.add(sub)
        elif fallback_wordlist:
            # Pure-Python DNS resolution fallback
            sem = asyncio.Semaphore(self.concurrency)
            loop = asyncio.get_running_loop()

            async def check_sub(prefix: str) -> None:
                candidate = f"{prefix}.{clean_domain}"
                if not self.scope.is_in_scope(candidate):
                    return
                async with sem:
                    await self.limiter.acquire()
                    try:
                        infos = await loop.getaddrinfo(candidate, None)
                        if infos:
                            discovered.add(candidate)
                    except socket.gaierror:
                        pass

            await asyncio.gather(*(check_sub(w) for w in fallback_wordlist))

        return sorted(discovered)

    def _resolve_ip(self, host: str) -> str | None:
        try:
            return socket.gethostbyname(host)
        except socket.gaierror:
            return None

    def _detect_tech(self, headers: dict[str, str], body: str) -> list[str]:
        tech: list[str] = []
        server = headers.get("server", "")
        powered = headers.get("x-powered-by", "")
        if server:
            tech.append(f"Server:{server}")
        if powered:
            tech.append(f"X-Powered-By:{powered}")

        signatures = {
            "React": ["__NEXT_DATA__", "data-reactroot", "react-dom"],
            "Vue": ["__NUXT__", "data-v-"],
            "Cloudflare": ["cf-ray", "__cf_bm"],
            "FastAPI/Uvicorn": ["uvicorn", "openapi.json"],
            "Django": ["csrftoken", "csrfmiddlewaretoken"],
        }
        lower_body = body.lower()
        lower_headers = str(headers).lower()
        for name, markers in signatures.items():
            if any(m.lower() in lower_body or m.lower() in lower_headers for m in markers):
                tech.append(name)
        return sorted(set(tech))

    async def probe_hosts(self, hosts: list[str]) -> list[TargetHost]:
        sem = asyncio.Semaphore(self.concurrency)
        results: list[TargetHost] = []

        async with httpx.AsyncClient(
            timeout=self.timeout,
            follow_redirects=True,
            verify=True,
        ) as client:

            async def probe_one(raw_host: str) -> TargetHost:
                host_name = self.scope.extract_host(raw_host)
                th = TargetHost(host=host_name, ip=self._resolve_ip(host_name))
                if not self.scope.is_in_scope(host_name):
                    return th

                for scheme in ("https", "http"):
                    url = f"{scheme}://{host_name}"
                    async with sem:
                        await self.limiter.acquire()
                        try:
                            resp = await client.get(url)
                            th.alive = True
                            th.status_code = resp.status_code
                            text = resp.text[:50000]
                            if "<title>" in text.lower():
                                start = text.lower().find("<title>") + 7
                                end = text.lower().find("</title>", start)
                                if end != -1:
                                    th.title = text[start:end].strip()[:120]
                            th.technologies = self._detect_tech(dict(resp.headers), text)
                            return th
                        except httpx.HTTPError:
                            continue
                return th

            results = await asyncio.gather(*(probe_one(h) for h in hosts))
        return results

    async def scan_ports_nmap(self, host: str, ports: str = "80,443,8000,8080,8443") -> list[dict[str, Any]]:
        clean_host = self.scope.extract_host(host)
        self.scope.assert_in_scope(clean_host)
        open_ports: list[dict[str, Any]] = []

        if shutil.which("nmap"):
            rc, xml_out, _ = await self._run_cmd(
                ["nmap", "-sV", "-T4", "-p", ports, "-oX", "-", clean_host],
                cmd_timeout=180.0,
            )
            if rc == 0 and "<nmaprun" in xml_out:
                root = ET.fromstring(xml_out)
                for port_el in root.findall(".//port"):
                    state_el = port_el.find("state")
                    if state_el is not None and state_el.attrib.get("state") == "open":
                        svc_el = port_el.find("service")
                        open_ports.append(
                            {
                                "port": int(port_el.attrib.get("portid", 0)),
                                "protocol": port_el.attrib.get("protocol", "tcp"),
                                "service": svc_el.attrib.get("name", "unknown") if svc_el is not None else "unknown",
                                "product": svc_el.attrib.get("product", "") if svc_el is not None else "",
                                "version": svc_el.attrib.get("version", "") if svc_el is not None else "",
                            }
                        )
        else:
            # Lightweight TCP connect fallback
            port_list = [int(p.strip()) for p in ports.split(",") if p.strip().isdigit()]
            for p in port_list:
                await self.limiter.acquire()
                try:
                    conn = asyncio.open_connection(clean_host, p)
                    _, writer = await asyncio.wait_for(conn, timeout=2.0)
                    writer.close()
                    await writer.wait_closed()
                    open_ports.append({"port": p, "protocol": "tcp", "service": "tcp-open"})
                except (OSError, asyncio.TimeoutError):
                    continue

        return open_ports
