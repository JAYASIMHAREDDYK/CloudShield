import { Counter, Histogram, Registry, collectDefaultMetrics } from 'prom-client';
import { Prisma } from '../../../prisma/generated/gateway/index.js';

const safeEndpointSet = ['/app-api/products', '/app-api/register', '/app-api/login', '/app-api/profile',
  '/app-api/{unknown}', '/api/auth/login'];

export function telemetryService(db, log, publish) {
  const registry = new Registry();
  collectDefaultMetrics({ register: registry, prefix: 'cloudshield_' });
  const requests = new Counter({
    name: 'cloudshield_requests_total', help: 'Inspected request outcomes', labelNames: ['action'],
    registers: [registry],
  });
  const dropped = new Counter({
    name: 'cloudshield_events_dropped_total', help: 'Events lost to queue overflow or database failures',
    registers: [registry],
  });
  const duration = new Histogram({
    name: 'cloudshield_inspection_seconds', help: 'Wall-clock time through the inspection pipeline',
    buckets: [0.001, 0.003, 0.01, 0.025, 0.05, 0.1, 0.25, 1], registers: [registry],
  });
  const queue = [];
  let writing = null;
  let closed = false;

  async function writeBatch() {
    while (queue.length) {
      const batch = queue.splice(0, 50);
      try {
        await db.$transaction(async tx => {
          await tx.securityEvent.createMany({ data: batch.map(item => item.event) });
          for (const { event, ttl } of batch) {
            if (ttl) await tx.ipBlock.create({ data: {
              ip: event.ip, source: 'AUTOMATIC', reason: 'Repeated rate-limit violations',
              expiresAt: new Date(event.occurredAt.getTime() + ttl),
            } });
          }
        });
      } catch {
        dropped.inc(batch.length);
        log.error({ count: batch.length }, 'Could not persist security events');
        continue;
      }
      for (const { event } of batch) {
        if (event.action !== 'ALLOW') publish('security:event', event);
      }
    }
  }

  function flush() {
    if (!writing) writing = writeBatch().finally(() => { writing = null; });
    return writing;
  }
  const timer = setInterval(() => { if (queue.length) void flush(); }, 80).unref();
  return {
    registry,
    enqueue(event, ttl) {
      if (closed) return;
      if (safeEndpointSet.includes(event.endpoint)) {
        requests.inc({ action: event.action });
        duration.observe(event.inspectionMicros / 1e6);
      }
      if (queue.length >= 2000) {
        dropped.inc();
        return;
      }
      queue.push({ event, ttl });
      if (queue.length >= 50) void flush();
    },
    authCounterFailure: () => log.warn('Could not update authentication failure counter'),
    async close() {
      closed = true;
      clearInterval(timer);
      await flush();
    },
  };
}

export async function summary(db, from, to) {
  const seconds = Math.max(1, (to.getTime() - from.getTime()) / 1000);
  const interval = seconds <= 600 ? '10 seconds' : seconds <= 7200 ? '1 minute'
    : seconds <= 86400 ? '15 minutes' : seconds <= 604800 ? '4 hours' : '1 day';
  const scope = Prisma.sql`"occurredAt" >= ${from} AND "occurredAt" <= ${to} AND "endpoint" IN (${Prisma.join(safeEndpointSet)})`;
  const [rows, timeline, categories, endpoints, bots, activeIncidents] = await Promise.all([
    db.$queryRaw`SELECT count(*)::int AS total,
      (count(*) FILTER (WHERE "action" IN ('ALLOW','ALERT')))::int AS allowed,
      (count(*) FILTER (WHERE "action" = 'BLOCK'))::int AS blocked,
      (count(*) FILTER (WHERE "action" = 'ALERT'))::int AS suspicious,
      (count(*) FILTER (WHERE "action" = 'RATE_LIMIT'))::int AS "rateLimited",
      (count(*) FILTER (WHERE "status" = 401))::int AS "authFailures",
      COALESCE(avg("latencyMs"), 0)::float AS "averageMs",
      COALESCE(percentile_cont(0.5) WITHIN GROUP (ORDER BY "latencyMs"), 0)::float AS "p50Ms",
      COALESCE(percentile_cont(0.95) WITHIN GROUP (ORDER BY "latencyMs"), 0)::float AS "p95Ms"
      FROM "SecurityEvent" WHERE ${scope}`,
    db.$queryRaw`
      WITH buckets AS (
        SELECT date_bin(${interval}::interval, "occurredAt", '2000-01-01'::timestamptz) AS time,
          count(*)::int AS requests,
          (count(*) FILTER (WHERE "action" IN ('BLOCK', 'RATE_LIMIT')))::int AS mitigated
        FROM "SecurityEvent" WHERE ${scope} GROUP BY 1
      )
      SELECT series.time, COALESCE(requests, 0) AS requests, COALESCE(mitigated, 0) AS mitigated
      FROM generate_series(
        date_bin(${interval}::interval, ${from}::timestamptz, '2000-01-01'::timestamptz),
        date_bin(${interval}::interval, ${to}::timestamptz, '2000-01-01'::timestamptz), ${interval}::interval
      ) AS series(time) LEFT JOIN buckets USING (time) ORDER BY 1`,
    db.$queryRaw`SELECT category, count(*)::int AS count FROM "SecurityEvent"
      WHERE ${scope} AND action <> 'ALLOW' GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 12`,
    db.$queryRaw`SELECT endpoint, count(*)::int AS count, avg("latencyMs")::float AS "averageMs"
      FROM "SecurityEvent" WHERE ${scope} GROUP BY 1 ORDER BY 2 DESC, 1`,
    db.$queryRaw`SELECT bot, count(*)::int AS count FROM "SecurityEvent"
      WHERE ${scope} AND endpoint LIKE '/app-api/%' GROUP BY 1 ORDER BY 1`,
    db.notification.count({ where: { readAt: null } }),
  ]);
  return { ...rows[0], perSecond: rows[0].total / seconds, activeIncidents, timeline, categories, endpoints, bots,
    from, to, interval, source: 'Captured store and login requests' };
}
