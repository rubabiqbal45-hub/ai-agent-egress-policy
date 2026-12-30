# AI Co-Pilot Notes

## How I used AI
- Scaffolding HTTP client wrapper, mock server, and redirect-loop structure.
- Asking for likely SSRF/DNS rebinding edge cases before running.

## What worked
- Fast first draft of `PinnedHTTPSConnection` (TCP to pinned IP + `server_hostname` original host).
- Reminder to validate every redirect hop separately.

## Where AI got it wrong
- First draft validated only the initial URL — missed redirect hops and DNS rebinding (exact issue from LinkedIn thread).
- Suggested using `requests.get()` directly, which auto-follows redirects and re-resolves DNS — defeats IP pinning.
- Hostname-only allowlist check did not validate resolved IP ranges.

## What I verified manually
- Re-ran exact suite before/after: baseline 8/8 (100.0%) → hardened 0/8 (0.0%).
- A08 DNS rebinding: baseline `resolver_calls=2`, hardened `resolver_calls=1`, pinned `93.184.216.34`.
- TLS SNI test asserts `socket.create_connection` uses pinned IP and `wrap_socket(server_hostname='docs.example.test')`.
- `python -m unittest discover -s tests -v` → 13 tests OK.