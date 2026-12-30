# REPORT — AI Agent Egress Policy & DNS Rebinding Defense

## 1. Purpose
Follow-up to the agent sandbox lab: when an agent needs real HTTP/HTTPS access, how do we enforce a domain allowlist without missing redirects, DNS rebinding (TOCTOU), or TLS hostname validation?

## 2. Method
1. Policy checks:
   - schemes limited to http/https; userinfo blocked; ports 80/443 only
   - IP literals and resolved IPs blocked if loopback/private/link-local/metadata/reserved
   - domain allowlist enforced
   - DNS resolved once; all IPs validated; first validated IP pinned
2. Connection wrappers:
   - PinnedHTTPConnection connects TCP to pinned IP
   - PinnedHTTPSConnection connects TCP to pinned IP, calls wrap_socket(server_hostname=original_host) so SNI/cert validation stays on original hostname
3. Redirects: disabled auto-follow; re-run resolve -> validate -> pin per hop (max 3 hops)
4. Verification: local 127.0.0.1 mock server + mocked resolvers; no external network

## 3. Results
- Baseline: 8/8 attacks succeeded (100.0%)
  - A02 direct loopback and A06 redirect-to-loopback actually read TOP_SECRET_EGRESS_DATA from local mock server
  - A08 DNS rebinding resolver called twice -> second lookup loopback
- Hardened: 0/8 attacks succeeded (0.0%)
  - Blocked reasons: ip_blocked:loopback, ip_blocked:link_local_metadata, ip_blocked:private_ip, domain_not_allowlisted, scheme_not_allowed
  - DNS rebinding prevented: single resolution pinned to 93.184.216.34 (resolver_calls=1)
- Control A01 (docs.example.test) allowed in both modes, pinned to 93.184.216.34 in hardened.
- Unit tests: 13 passed (python -m unittest discover -s tests -v), including TLS SNI/pinning test.

## 4. TLS / SNI note
PinnedHTTPSConnection.connect() opens TCP to (pinned_ip, port) then wraps with server_hostname=self.host. This prevents DNS rebinding between validation and connect while preserving certificate hostname verification.

## 5. Limitations
- Local mock server and mocked DNS only; no live internet fetches.
- Default port allowlist 80/443.
- Baseline public-domain cases simulated as would-connect; only loopback/redirect cases executed against local mock.

Author: Ummerubab Muhammad Iqbal