# HawkPulse

Scope-aware recon and vulnerability triage toolkit for authorized security
assessments (bug bounty engagements, pentests, internal red team work).

HawkPulse is built around one core idea: **every action passes through an
explicit scope gate before it runs.** Nothing in this tool touches a host
that is not present in your `scope.json` allow-list, and every out-of-scope
pattern is checked first and takes priority.

## Design principles

- **Scope is law.** `core/scope.py` is the single source of truth for what
  is in-scope and out-of-scope. Every module calls into it before issuing
  a request. Denylist entries always win over allowlist entries.
- **Rate-limited by default.** `core/rate_limiter.py` enforces a configurable
  requests-per-second ceiling per host so recon never becomes a DoS.
- **Everything is logged.** Every outbound request, finding, and decision
  is written to `outputs/telemetry/` for later audit and for your bug
  bounty report's methodology section.
- **No silent scope creep.** If a redirect, subdomain discovery, or crawl
  takes HawkPulse to a host outside scope, that host is recorded as
  "observed-out-of-scope" and skipped, never followed.

## Project layout

```
hawkpulse/
├── config/                  # settings + scope definitions (YAML/JSON)
├── data/
│   ├── payloads/             # probe payloads for web_audit / llm_audit
│   └── wordlists/            # subdomain / path wordlists
├── outputs/
│   ├── reports/               # generated triage reports
│   └── telemetry/             # raw request/response logs
├── hawkpulse/
│   ├── cli.py                 # typer-based CLI entrypoint
│   ├── web_ui.py               # optional FastAPI dashboard
│   ├── core/                   # scope engine, rate limiter, data models
│   ├── modules/                 # recon, web_audit, llm_audit, soc_telemetry, triage_report
│   └── integrations/             # llm_client for AI-assisted triage
└── tests/
```

## Quick start

```bash
pip install -e ".[dev]"
cp config/settings.example.yaml config/settings.yaml
cp config/scope.example.json config/scope.json
# edit config/scope.json with YOUR authorized in-scope / out-of-scope hosts
hawkpulse recon --config config/settings.yaml
```

## Usage policy

HawkPulse does not perform any authorization checks on your behalf. You
are responsible for only populating `scope.json` with hosts you have
explicit written permission to test (e.g. a Bugcrowd or HackerOne program
you are enrolled in). Running this tool against hosts you are not
authorized to test is your responsibility, not the tool's.
