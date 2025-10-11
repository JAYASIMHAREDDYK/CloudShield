# Project and interview notes

## Abstract

CloudShield is a Node.js security gateway for a private demonstration application. It combines
reactive HTTP forwarding, Redis-based traffic budgets, bounded signature inspection, authenticated
operator controls, and a dashboard backed by PostgreSQL evidence. The implementation illustrates
how to apply consistent security policy at an application boundary and explain each observed
decision using a correlation ID and point contributions.

## Resume description

Built a Node.js cloud application security gateway with configurable WAF inspection, atomic
Redis token buckets, JWT/RBAC, and live Socket.IO monitoring. Verified request forwarding, policy
changes, rate limits, event persistence, and reporting with Testcontainers and Playwright. Packaged
the services with Docker Compose and defined an EC2 deployment with Terraform.

## JavaScript and Node.js questions

| Question | Discussion |
| --- | --- |
| How does Node handle concurrent I/O? | JavaScript executes on an event loop while sockets and database drivers wait asynchronously. Promises schedule continuations. Synchronous CPU work delays all pending requests in that process. |
| What does `await` guarantee? | It suspends the current async function until its promise settles. It does not serialize independent HTTP requests or make a read–modify–write across services atomic. |
| Where does this project use closures? | Router factories capture the injected database and policy services. Rate and telemetry factories capture state without exposing it globally. Construct one shared service instance per process. |
| Why must Express middleware order be deliberate? | The gateway assigns a request ID, applies traffic policy, inspects bounded content, then authenticates operators or forwards the store route. Error middleware sees failures forwarded from these layers. |
| Why use buffers and streams? | Buffers preserve the exact validated request bytes forwarded to the store. Bodies are bounded before buffering. The response streams back through the proxy to respect downstream backpressure. |
| When would worker threads help? | For measured CPU-bound JavaScript work such as heavier classifiers. The existing Argon2 binding uses native work and caps concurrent hashing. Database and network waits already use asynchronous I/O. |
| How do the server keep-alive and proxy timeouts interact? | Keep-alive reuses sockets between requests. Header, request, and upstream response timeouts bound different wait stages. Configure them together with the edge timeout. |
| How are memory and errors managed? | Validate bounded input, cap connections and the event queue, use structured error responses, and expose event-loop and memory metrics. Shutdown drains queued events and closes network clients. |
| How does Node trust the correct source IP? | It reads the immediate socket peer. A forwarded header is accepted only from a configured trusted peer and only if it represents one valid address. |
| Why are operator and customer JWTs separate? | Their secrets, issuer and audience differ, so a token from one trust domain cannot authorize the other. Operator roles are resolved server-side on protected HTTP requests. |

## Security, cloud, and system design questions

- Explain the difference between signature matching, a probability estimate, and an explainable risk score.
- Walk through Redis TIME, fractional token refill, and the Lua atomicity boundary across instances.
- Describe the difference between per-IP budgets, NAT collateral effects, and the shared endpoint bucket.
- Explain why malformed request defenses and authentication remain active in WAF monitor mode.
- Describe how Caddy, private networks, security groups, and IMDSv2 credentials define different trust boundaries.
- Explain signed JWT integrity, key rotation, Argon2id, and why random high-entropy API keys use a digest.
- Explain false-positive and false-negative measurements using the labeled fixture and discuss its generalization limits.
- Compare a durable event-stream design to the current bounded batch queue, including crash behavior.
- Describe what happens when PostgreSQL, Redis, or the private upstream is unavailable.
- Discuss how to place a load balancer in front of multiple gateway instances without weakening client-IP verification.

## Suggested academic review

Demonstrate a benign product search, a controlled firewall detection, a viewer permission check,
a temporary block, and a report download. Explain the event persistence schema and show the
measured performance methodology. List limitations and what you would change for a production service.
