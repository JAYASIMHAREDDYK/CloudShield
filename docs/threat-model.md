# Threat model

## Assets and trust boundaries

- Caddy is the public ingress. The browser, API clients, submitted data, and Internet-provided forwarding headers are untrusted.
- The gateway is the inspection and operator authorization boundary. Its proxy target and routable store endpoints are statically configured.
- The store, PostgreSQL, and Redis share a private Docker network. PostgreSQL uses separate database owners and passwords for gateway and store.
- Shared signing secrets, Redis credentials, customer password hashes, API key digests, operator identities, and captured source addresses are sensitive.
- SMTP and optional AWS endpoints are external services. Alerts carry a category, timestamp, and correlation ID. Reports contain aggregate statistics.

| Threat | Mitigation | Remaining risk |
| --- | --- | --- |
| Injection and unexpected targets | Bounded signatures, exact route allowlist, schema validation, parameterized PostgreSQL access, and no shell calls from submitted fields | Signature coverage has false positives and negatives. Normalization differs across protocols and representations. |
| Malformed or expensive HTTP input | Node parser, bounded headers, UTF-8 JSON only, body and target caps, server and proxy timeouts, literal custom rules | A reverse proxy or HTTP parser can reject a request before the gateway can record it. Connection exhaustion and volumetric attacks remain. |
| Application-layer bursts | One Lua decision for IP, IP-by-endpoint, and shared endpoint budgets, plus expiring violation counters and Retry-After | Shared NATs can cause collateral blocks, rotating clients dilute IP limits, and the shared Redis slot limits horizontal capacity. |
| Automation | Frequency and repetition are combined with headers and configurable scoring | Legitimate automation can look suspicious. Low-rate bots can look ordinary. |
| Credential attacks | Argon2id, expiring audience-bound JWTs, bounded hashing jobs, per-IP login counters, and server-side role checks | A distributed password spray or a stolen valid bearer can bypass IP heuristics. The demo has no MFA and changing a password leaves already issued JWTs valid until expiry. |
| Boundary spoofing | Caddy replaces forwarded client IP, exact trusted peer addresses, and a proxy request header allowlist | A compromised trusted proxy can misrepresent source addresses. Deployment changes require testing the forwarding chain. |
| Log and report injection | Allowlisted stored metadata, no raw URLs or bodies, no captured secrets, CSV formula escaping and safe PDF text | Source IPs and operator identities are still personal data. Restrict access, backups, and snapshots. |
| Operator abuse | Scoped operator roles, versioned policy writes, policy audit, and bootstrap-account protection | A compromised administrator can still lower protection or change operational settings. An IP allowlist grants deliberate inspection exemptions. |
| Store access without gateway | Only Caddy publishes store API routes. The store checks customer JWTs for profile access. | The host and services on the trusted Docker network can reach the private service. Network segmentation and host hardening matter. |
| Redis/PostgreSQL outages | Redis-dependent inspection fails closed. Health degrades on failed dependencies. Events batch into a bounded queue with a drop metric. | Queue overflow, process crashes, or failed writes can lose events. Redis block state and PostgreSQL history can diverge after a partial failure. |
| Notifications and export | Per-source/category deduplication, a delivery lease, bounded retries, S3 prefix restriction and encryption | SMTP acknowledgments and notification state can diverge after a worker crash. Alert thresholds and email routing require operator tuning. |

Dashboard incident counts use unacknowledged alert records. The WAF monitor toggle leaves transport
safety checks, authorization, and rate protection active. Store and dashboard sign-in share IP
budgets to make the local demonstration observable. Active operators retain access to blocked-IP
and incident controls. Data such as client-provided query values, credentials, headers, and cookies
is purposely absent from security-event storage.
