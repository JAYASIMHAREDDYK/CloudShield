import { Router } from 'express';
import { z } from 'zod';
import { validate, HttpError } from '../../../security-service/src/http.js';
import { ipSchema } from '../../../security-service/src/policy.js';
import { summary } from '../services/events.js';

const date = z.iso.datetime({ offset: true }).transform(value => new Date(value));
const dateQuery = { from: date.optional(), to: date.optional() };
const filters = z.strictObject({
  ...dateQuery, page: z.coerce.number().int().min(1).max(1000).default(1),
  size: z.coerce.number().int().min(1).max(100).default(25),
  action: z.enum(['ALLOW', 'ALERT', 'BLOCK', 'RATE_LIMIT']).optional(),
  severity: z.enum(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']).optional(),
  bot: z.enum(['NORMAL', 'AUTOMATED', 'SUSPICIOUS', 'HIGH_RISK']).optional(),
  status: z.coerce.number().int().min(100).max(599).optional(),
  ip: ipSchema.optional(), q: z.string().trim().max(100).optional(),
});
export const id = z.uuid();

export function windowFor(input, hours = 1) {
  const to = input.to ?? new Date();
  const from = input.from ?? new Date(to.getTime() - hours * 3600000);
  if (from >= to || to - from > 31 * 86400000) throw new HttpError(400, 'Select a date range of up to 31 days');
  return { from, to };
}

export function eventRoutes({ db, guard, snapshot }) {
  const router = Router({ caseSensitive: true, strict: true });
  router.get('/me', (_req, res) => res.json(res.locals.user));
  router.get('/health', async (_req, res) => res.json(await snapshot()));
  router.get('/overview', async (req, res) => {
    const { from, to } = windowFor(validate(z.strictObject(dateQuery), req.query));
    res.json(await summary(db, from, to));
  });
  router.get('/endpoints', (_req, res) => res.json(snapshot.endpoints()));
  router.get('/policy', (_req, res) => res.json(snapshot.policy()));
  router.get('/events', async (req, res) => {
    const filter = validate(filters, req.query);
    const { from, to } = windowFor(filter, 24);
    const where = {
      occurredAt: { gte: from, lte: to },
      ...Object.fromEntries(['action', 'severity', 'bot', 'status', 'ip'].filter(key => filter[key] !== undefined)
        .map(key => [key, filter[key]])),
    };
    if (filter.q) {
      const search = filter.q.replace(/[\\%_]/g, '\\$&');
      where.OR = ['category', 'endpoint', 'ip', 'method'].map(field => ({ [field]: { contains: search, mode: 'insensitive' } }));
      if (id.safeParse(filter.q).success) where.OR.push({ id: filter.q });
    }
    const [items, total] = await db.$transaction([
      db.securityEvent.findMany({ where, orderBy: [{ occurredAt: 'desc' }, { id: 'desc' }],
        skip: (filter.page - 1) * filter.size, take: filter.size }),
      db.securityEvent.count({ where }),
    ]);
    res.json({ items, total, page: filter.page, size: filter.size });
  });
  router.get('/events/:id', async (req, res) => {
    const event = await db.securityEvent.findUnique({ where: { id: validate(id, req.params.id) } });
    if (!event) throw new HttpError(404, 'Event is unavailable or has expired');
    res.json(event);
  });
  router.get('/blocks', async (_req, res) => {
    const history = await db.ipBlock.findMany({ orderBy: { startedAt: 'desc' }, take: 120 });
    const ips = [...new Set(history.map(row => row.ip))];
    const ttls = await Promise.all(ips.map(async ip => [ip, await guard.ttl(ip)]));
    const active = ttls.filter(([, ttl]) => ttl > 0).map(([ip, ttl]) => ({
      ip, ttl, expiresAt: new Date(Date.now() + ttl),
      reason: history.find(row => row.ip === ip && !row.releasedAt)?.reason ?? 'Active Redis block',
    }));
    res.json({ active, history });
  });
  router.get('/notifications', async (_req, res) => {
    res.json(await db.notification.findMany({
      orderBy: { occurredAt: 'desc' }, take: 100, omit: { dedupeKey: true, nextTry: true, attempts: true },
    }));
  });
  return router;
}
