# Monitoring

The dashboard reads PostgreSQL aggregates for captured traffic and the authenticated health API for
service checks. Socket.IO sends authenticated incident updates. Polling refreshes charts after reconnects.

## Prometheus exposition

The gateway exposes metrics on its own loopback interface. Inspect them from the gateway container.

```sh
docker compose exec -T gateway node -e 'fetch("http://127.0.0.1:8080/metrics").then(r=>r.text()).then(console.log)'
```

- `cloudshield_requests_total{action}` counts captured store and login outcomes.
- `cloudshield_inspection_seconds` records the gateway processing stage through rule and traffic decisions.
- `cloudshield_events_dropped_total` records queue overflow and database write failures.
- Default process metrics include event loop delay, heap, RSS, and CPU time.

## AWS CloudWatch

Set `CLOUDWATCH_ENABLED=true` on the EC2 stack to publish one-minute summaries in the
`CloudShield` namespace. The metrics are `CapturedRequests`, `MitigatedRequests`, and `GatewayRSS`.
The additional Compose AWS file sends structured logs to the provisioned log group. The
dashboard reports the last publication result. Check SDK access and the host clock if this status fails.
CloudWatch Logs ingestion and custom metrics can incur AWS charges.
