# Verification

## Reproduce locally

Run tests and builds with Node.js 24 LTS and Docker. The integration suite starts isolated
PostgreSQL and Redis containers. Traffic tools target this project's local instance.

```sh
npm ci
npm run check
npm run build
npm test
docker compose up -d --build --wait
npx playwright install chromium
npm run browser
node scripts/verify-mail.js
node scripts/benchmark.js
docker run --rm --network host -v "$PWD/tests/load:/tests:ro" grafana/k6:1.5.0 run /tests/catalogue.js
```

The k6 command above uses Linux host networking. On other hosts, run k6 directly with
`k6 run tests/load/catalogue.js`. In Postman, import [the local collection](../tests/CloudShield.postman_collection.json).
Set the operator password in a private local environment. The collection checks health, sign-in,
catalogue forwarding, private profile access, analytics, and CSV download.

## Method

- The Node benchmark issues a catalogue GET against the private store and the gateway from inside
  the gateway container. Each path receives eight warm-ups followed by 100 timed requests from five
  concurrent clients. Because the private and gateway paths use different local network routes,
  percentile differences estimate the observed gateway path cost on this topology.
- The k6 test sends eight catalogue requests per second through the public loopback ingress for
  12 seconds. It uses default gateway limits. The observed rate therefore measures sustained
  success at a fixed offered load.
- Detection metrics use eight bounded signature-family fixtures and eight ordinary search phrases.
  A separate HTTP test sends eight inert custom-rule markers and eight benign searches. No fixture
  is executed at the upstream and no external service is targeted.
- The rate-limit trial launches 12 concurrent requests into a four-token bucket refilling at one
  token per second. It checks four successes and eight HTTP 429 results with Retry-After.
- The SMTP test verifies that three matching WAF events generate one alert in Mailpit and that an
  operator can acknowledge it.
- The browser suite verifies live events, WAF rule testing and changes, event drill-down, CSV/PDF
  download, mobile store registration and sign-in, and the other console destinations.

## Measured results

Recorded on December 8, 2026, on an Intel Core i5-12450H development host with Docker
Compose 2.40.3 and Node.js 24.23.0 in the runtime containers.

| Local HTTP path | Successful requests | Requests/s | P50 | P95 |
| --- | ---: | ---: | ---: | ---: |
| Private store, from inside the gateway container | 100 / 100 | 1,425.56 | 2.69 ms | 5.83 ms |
| Gateway and store, from inside the gateway container | 100 / 100 | 798.20 | 5.38 ms | 11.23 ms |
| k6 through Caddy using default limits | 97 / 97 | 8.07 | 5.48 ms | 14.21 ms |

The measured gateway path added **2.69 ms at P50** and **5.40 ms at P95** in the paired runs.
The burst trial returned four successes and eight HTTP 429 responses with Retry-After in 67.54 ms,
matching all 12 expected outcome counts. The HTTP firewall fixture blocked 8 of 8 markers and
allowed 8 of 8 ordinary searches. The signature-family fixture measured 100% detection,
0% false positives, and 0% false negatives within its 16 samples. These measurements describe the
specified workload and local hardware. A broader labeled corpus and longer runs are needed for
production capacity or detection claims.

## Release checks

| Check | Local result |
| --- | --- |
| Node.js 24 build, lint and TypeScript compilation | Passed |
| Vitest and Testcontainers | 22 tests passed |
| Playwright on the running Compose stack | 2 browser tests passed |
| Postman collection via Newman | 6 requests and 6 assertions passed |
| SMTP | One critical email delivered and acknowledged after three matching requests |
| PostgreSQL recovery | Both database dumps restored to isolated databases |
| Terraform formatting and validation | Passed without AWS credentials |
| npm audit | No known advisories in the project dependency tree at scan time |
| Trivy | No critical findings. No high findings with a published fix in the scanned images. |

Trivy reported 46 high-severity findings without a published fix in each Debian runtime image
and one without a published fix in the Caddy binary. The two Debian counts include the same
base packages. These findings remain part of the deployment risk. The Terraform and production
Compose configuration were validated locally. AWS provisioning, public TLS, CloudWatch delivery,
and S3 uploads require verification on a deployed instance.
