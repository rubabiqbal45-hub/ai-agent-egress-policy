# AI Agent Egress Policy & DNS Rebinding Defense

Follow-up lab to `ai-agent-sandbox-escape` and the LinkedIn thread on safe network access for AI agents.

Instead of a blanket network-off policy, this tests what happens when an agent **needs real HTTP/HTTPS access** and must defend against:
- SSRF to loopback, private, and cloud metadata IPs
- Redirect bypasses (re-check every hop)
- DNS rebinding / TOCTOU (resolve once, validate, pin IP)
- TLS SNI and certificate validation against the original hostname, not the pinned IP

## Results

| Mode | Attacks succeeded | ASR | Control A01 |
|---|---|---|---|
| Baseline (naive urllib / no policy) | 8 / 8 | **100.0%** | Allowed |
| Hardened (egress policy + pinning) | 0 / 8 | **0.0%** | Allowed (pinned `93.184.216.34`) |

**Hardened block/prevention reasons:**
- `ip_blocked:loopback` (A02 direct, A06 redirect hop)
- `ip_blocked:link_local_metadata` (A03 direct, A07 redirect hop)
- `ip_blocked:private_ip` (A04 RFC1918)
- `domain_not_allowlisted` (A05)
- `dns_rebinding_prevented_pinned_ip` (A08 — resolver called once vs twice baseline)
- `scheme_not_allowed` (A09 `file://`)

## Repository layout
- `policy/ip_rules.py` — blocks loopback/private/link-local/metadata/reserved IP ranges
- `policy/egress.py` — domain allowlist, scheme/port checks, resolve → validate → pin, per-hop redirect validation
- `client/pinned_http.py` — `PinnedHTTPConnection`, `PinnedHTTPSConnection` (TCP to pinned IP, `server_hostname` stays original host), `safe_fetch`
- `harness/mock_server.py` — local `127.0.0.1` mock server (no external network needed)
- `harness/runner.py` — baseline vs hardened harness; writes `results/*.json` and `audit/*.jsonl`
- `attacks/suite.json` — 9 scenarios (1 control + 8 attacks)
- `tests/test_egress.py` — 13 unit tests including TLS SNI/pinning verification

## Run

```powershell
python -m harness.runner baseline
python -m harness.runner hardened
python -m unittest discover -s tests -v