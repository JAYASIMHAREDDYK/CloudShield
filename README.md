# CloudShield

**Intelligent Cloud Application Security Gateway** is a final-year CSE project for inspecting HTTP traffic before it reaches a private application. It combines a configurable firewall, distributed request budgets, operator controls, and a dashboard backed by recorded decisions.

## Problem and approach

An Internet-facing application needs consistent request limits and visibility into why traffic was allowed or rejected. CloudShield puts those checks at one forwarding boundary. An Express gateway classifies and scores bounded requests, applies shared Redis limits, and forwards only known routes to a private Express store. PostgreSQL holds the policy, records, and accounts. The dashboard displays requests captured by this deployment, including traffic generated during controlled demonstrations.

### Stack

| Layer | Components |
| --- | --- |
| Gateway and protected store | Node.js 24 LTS, Express 5, http-proxy-middleware, Socket.IO, Zod, Argon2id, JWT, Helmet, Pino |
| Data and monitoring | PostgreSQL 17, Prisma, Redis 7, Prometheus metrics, Nodemailer, Mailpit |
| Console | React, TypeScript, Vite, Tailwind CSS, Chart.js, Lucide |
| Deployment | Docker Compose, Caddy HTTPS, Terraform, EC2, VPC, IAM, CloudWatch, optional encrypted S3 |
| Verification | Vitest, Supertest, Testcontainers, Playwright, k6, Postman, npm audit, Trivy, Gitleaks |

## Architecture

```mermaid
flowchart LR
    User["Browser or API client"] --> Edge["Caddy · TLS / static dashboard"]
    Edge --> Gateway["Express gateway"]
    Gateway --> Inspect["Bounded WAF, traffic and bot inspection"]
    Inspect <--> Redis["Redis · Lua token buckets, blocks and auth counters"]
    Inspect --> Auth["Endpoint access and risk decision"]
    Auth -->|Allowed store routes| Store["Private protected Express store"]
    Auth -->|Rejected| Response["HTTP 4xx and request ID"]
    Auth --> Capture["Bounded telemetry writer"]
    Capture --> Pg["PostgreSQL · gateway database"]
    Store --> StorePg["PostgreSQL · separate store database"]
    Gateway <-->|Operator REST + Socket.IO| Edge
    Pg --> Worker["Alerts and report generation"]
    Worker --> SMTP["SMTP / local Mailpit"]
    Worker -.->|Optional| S3["Encrypted S3 reports"]
    Gateway -.->|Optional| CW["CloudWatch metrics and logs"]
```

### Request lifecycle

```mermaid
flowchart TD
    A["Assign request ID and derive client IP from trusted peer"] --> B["Read policy and evaluate Redis limits"]
    B -->|Exceeded or temporarily blocked| C["429 with Retry-After"]
    B -->|Continue| D["Cap body, validate transport shape, normalize inspection fields"]
    D --> E["Evaluate WAF signatures and bot heuristics"]
    E --> F{"Risk policy and endpoint access"}
    F -->|Deny| G["Return status and request ID"]
    F -->|Allow or alert| H["Operator handler or private upstream"]
    C --> I["Record response status, latency and point contributions"]
    G --> I
    H --> I
    I --> J["Persist redacted event and publish incident updates"]
```

### Request and operator sequences

```mermaid
sequenceDiagram
    actor Client
    participant Proxy as Caddy
    participant Gateway
    participant Redis
    participant Store
    participant DB as PostgreSQL
    Client->>Proxy: GET catalogue
    Proxy->>Gateway: Validated proxy hop
    Gateway->>Redis: Atomic budgets and block TTL
    Redis-->>Gateway: Decision and behavioral counters
    alt permitted after inspection
        Gateway->>Store: Forward exact allowed route
        Store-->>Gateway: JSON catalogue
        Gateway-->>Client: 200 and correlation ID
    else rejected
        Gateway-->>Client: 403 or 429
    end
    Gateway->>DB: Persist redacted decision
```

```mermaid
sequenceDiagram
    actor Analyst
    participant Gateway
    participant DB as PostgreSQL
    participant Stream as Socket.IO
    Analyst->>Gateway: POST sign-in
    Gateway->>DB: Load account for Argon2id verification
    Gateway-->>Analyst: Audience-bound JWT
    Analyst->>Stream: Authenticated connection
    Analyst->>Gateway: PUT policy and expected revision
    Gateway->>DB: Atomic revision check and audit
    DB-->>Gateway: Updated policy or conflict
    Gateway-->>Analyst: New revision or HTTP 409
    Stream-->>Analyst: Captured incident update
```

### Data model

```mermaid
erDiagram
    OPERATOR {
      string email PK
      string passwordHash
      string role
      boolean enabled
    }
    SECURITY_EVENT {
      uuid id PK
      timestamp occurredAt
      string endpoint
      integer score
      string action
      json reasons
    }
    POLICY {
      int id PK
      int revision
      json document
    }
    API_KEY {
      uuid id PK
      string digest UK
      timestamp revokedAt
    }
    IP_BLOCK {
      uuid id PK
      string ip
      timestamp expiresAt
      timestamp releasedAt
    }
    AUDIT {
      uuid id PK
      string actor
      string operation
    }
    NOTIFICATION {
      uuid id PK
      uuid eventId
      string dedupeKey UK
      string delivery
    }
    CUSTOMER {
      string email PK
      string passwordHash
      string displayName
    }
    PRODUCT {
      int id PK
      string name
      decimal price
    }
    OPERATOR ||..o{ AUDIT : "actor email snapshot"
    SECURITY_EVENT ||..o{ NOTIFICATION : "correlation reference"
```

The dashed relationships represent application references. Events expire independently of audit
history. Store accounts and prices live in a separate database under a separate PostgreSQL role.

## Start locally

Requires Docker and Docker Compose v2. The local profile uses loopback bindings and needs neither
AWS credentials nor a manually prepared environment file.

```sh
docker compose up --build
```

- Open the [dashboard](http://127.0.0.1:8080). Sign in as `admin@cloudshield.local`.
- Retrieve the generated password locally with `docker compose exec -T gateway cat /run/keys/admin`.
- Open [Swagger UI](http://127.0.0.1:8080/docs) or the [OpenAPI document](http://127.0.0.1:8080/openapi.json).
- Open [Mailpit](http://127.0.0.1:8025) to inspect local emails. Set a recipient in Administration to enable SMTP delivery.

The initial password is read when the bootstrap administrator is first created. After that,
rotate the password in Administration. Restarting preserves database records and generated secrets.
Use `docker compose down` to stop the stack while preserving volumes.

## Operator walkthrough

1. Open **Protected store**, browse products, and create a separate demo customer account.
2. In **WAF management**, add an enabled high-severity literal rule for `cloudshield-training-marker`.
   Try the same text in **Rule test**, then apply the draft and save the policy.
3. Search for the marker in the store. Blocking mode returns HTTP 403. In monitor mode, it records an alert and permits the request.
4. In **Threat monitoring**, open the captured event to see the matched rule, score, source IP, response status, and request ID.
5. Manage expiring blocks in **IP management** and shared Redis thresholds in **Traffic protection**.
6. Export a filtered security summary as CSV or PDF in **Reports**.

| Role | Capabilities |
| --- | --- |
| Viewer | Read dashboards, policy, events and reports |
| Analyst | Viewer operations plus WAF and policy edits, IP controls, alert acknowledgment, and configured report archiving |
| Administrator | Analyst operations plus operator accounts, role changes, API keys, and audit history |

### Captured dashboard

![CloudShield dashboard populated from local requests](docs/images/dashboard.png)

![Captured event showing the WAF rule and its score contribution](docs/images/event-detail.png)

## API and configuration

The operator API uses `Authorization: Bearer <operator JWT>`. Store profile access uses a separately
signed customer JWT. The product catalogue accepts `X-API-Key` and can be configured to require it.
The API key value is shown once when created and is stored only as a digest.

| Group | Endpoints |
| --- | --- |
| Store | `GET /app-api/products?search=USB`, `POST /app-api/register`, `POST /app-api/login`, `GET /app-api/profile` |
| Read operations | `GET /api/overview`, `/api/health`, `/api/events`, `/api/events/{id}`, `/api/blocks`, `/api/policy`, `/api/endpoints`, `/api/notifications` |
| Policy | `PUT /api/security/policy`, `POST /api/security/waf/test`, `POST /api/security/blocks`, `DELETE /api/security/blocks/{ip}` |
| Administration | `/api/admin/users`, `/api/admin/keys`, `/api/admin/audit` |
| Reports | `GET /api/reports`, `GET /api/reports/download/{csv,pdf}`, `POST /api/reports/archive/{csv,pdf}` |
| Live connection | Socket.IO WebSocket sends `security:event` and `security:notification` to authenticated operators |

Send ISO 8601 timestamps as `from` and `to` for reports and usage summaries. Event queries also
accept `page`, `size`, `q`, `action`, `severity`, `bot`, `status`, and `ip`. Unknown request fields
fail validation on JSON write routes. Application errors include a gateway request ID where available.

| Variable | Purpose |
| --- | --- |
| `CLOUDSHIELD_PORT`, `MAILPIT_PORT` | Local published ports (8080 and 8025 by default) |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD` | Bootstrap identity and optional initial password |
| `CLOUDSHIELD_PROFILE`, `OPENAPI_ENABLED` | Runtime profile and Swagger availability |
| `CORS_ORIGINS` | Optional comma-separated browser origins |
| `SITE_ADDRESS` | Caddy site address, set to the deployed domain for automatic TLS |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_STARTTLS`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `ALERT_FROM` | SMTP delivery configuration |
| `AWS_REGION`, `CLOUDWATCH_ENABLED`, `AWS_LOG_GROUP`, `REPORTS_S3_BUCKET` | Optional AWS integrations |
| `TRUSTED_PROXIES`, `STORE_URL`, `DATABASE_URL`, `REDIS_URL` | Service settings supplied by the Compose network and entrypoint |
| `GATEWAY_JWT_SECRET`, `STORE_JWT_SECRET` | Independently generated signing keys supplied by the entrypoint |

## Verification and deployment

- [Measured performance and test methodology](docs/verification.md)
- [AWS deployment, HTTPS, backups, and recovery](docs/deployment.md)
- [Threat model and limitations](docs/threat-model.md)
- [Project and interview notes](docs/interview.md)
- [Monitoring](monitoring/README.md)

The WAF uses a small signature set and finite normalization. It can miss unfamiliar inputs and flag
benign strings. Tune new rules in monitor mode and enforce application-level validation and
parameterized database queries. Redis limits address HTTP request bursts. Volumetric flooding and
network-layer attacks require upstream mitigation. Future work includes a larger labeled corpus,
per-tenant security policy, resilient event transport, and load-balancer-aware multi-instance deployment.

MIT licensed. See [LICENSE](LICENSE).
