import { Router } from 'express';
import { z } from 'zod';
import { credentials, hashPassword } from '../../../security-service/src/auth.js';
import { HttpError, validate } from '../../../security-service/src/http.js';
import { ipSchema, policySchema } from '../../../security-service/src/policy.js';
import { inspect } from '../../../security-service/src/inspection.js';
import { hashKey, issueKey, operatorProjection, roles } from './auth.js';
import { id } from './events.js';

const label = z.string().trim().min(1).max(80);
const role = z.enum(['ADMIN', 'ANALYST', 'VIEWER']);
const email = credentials.shape.email;
const blockInput = z.strictObject({
  ip: ipSchema, seconds: z.number().int().min(5).max(86400), reason: z.string().trim().min(3).max(200),
});
const keyProjection = { id: true, label: true, createdAt: true, revokedAt: true };
const actor = res => res.locals.user.email;
const audit = (tx, res, operation, resource) => tx.audit.create({ data: { actor: actor(res), operation, resource } });

export function operatorActions({ db, policies, guard }) {
  const router = Router({ caseSensitive: true, strict: true });
  router.use(roles('ADMIN', 'ANALYST'));
  router.put('/policy', async (req, res) => {
    const { revision, policy } = validate(z.strictObject({ revision: z.number().int().nonnegative(), policy: policySchema }), req.body);
    res.json(await policies.replace(revision, policy, actor(res)));
  });
  router.post('/waf/test', (req, res) => {
    const { sample, policy } = validate(z.strictObject({
      sample: z.string().max(1024), policy: policySchema.optional(),
    }), req.body);
    const selected = policy ?? policies.get().policy;
    const findings = inspect({ path: '/', body: sample }, selected);
    res.json({ findings, mode: selected.monitorOnly ? 'MONITOR' : 'BLOCKING' });
  });
  router.post('/blocks', async (req, res) => {
    const { ip, reason, seconds } = validate(blockInput, req.body);
    if (policies.get().policy.ipAllowlist.includes(ip)) throw new HttpError(409, 'Remove the address from the IP allowlist first');
    const row = await db.$transaction(async tx => {
      // A per-address lock serializes concurrent operator mutations across instances.
      await tx.$queryRaw`SELECT 1::int AS lock FROM pg_advisory_xact_lock(hashtext(${ip}))`;
      await guard.block(ip, seconds);
      const now = new Date();
      await tx.ipBlock.updateMany({ where: { ip, releasedAt: null, expiresAt: { gt: now } }, data: { releasedAt: now } });
      const block = await tx.ipBlock.create({ data: { ip, reason, source: 'MANUAL', expiresAt: new Date(Date.now() + seconds * 1000) } });
      await audit(tx, res, 'IP_BLOCK', ip);
      return block;
    });
    res.status(201).json(row);
  });
  router.delete('/blocks/:ip', async (req, res) => {
    const ip = validate(ipSchema, req.params.ip);
    await db.$transaction(async tx => {
      await tx.$queryRaw`SELECT 1::int AS lock FROM pg_advisory_xact_lock(hashtext(${ip}))`;
      await guard.unblock(ip);
      const now = new Date();
      await tx.ipBlock.updateMany({ where: { ip, releasedAt: null, expiresAt: { gt: now } }, data: { releasedAt: now } });
      await audit(tx, res, 'IP_UNBLOCK', ip);
    });
    res.sendStatus(204);
  });
  router.put('/notifications/:id/read', async (req, res) => {
    await db.$transaction(async tx => {
      const resource = validate(id, req.params.id);
      const updated = await tx.notification.updateMany({ where: { id: resource, readAt: null }, data: { readAt: new Date() } });
      if (updated.count) await audit(tx, res, 'ACKNOWLEDGE_ALERT', resource);
    });
    res.sendStatus(204);
  });
  return router;
}

export function adminRoutes({ db, env }) {
  const router = Router({ caseSensitive: true, strict: true });
  router.use(roles('ADMIN'));
  router.get('/audit', async (_req, res) => res.json(await db.audit.findMany({ orderBy: { occurredAt: 'desc' }, take: 200 })));
  router.get('/users', async (_req, res) => res.json(await db.operator.findMany({
    select: operatorProjection, orderBy: { email: 'asc' }, take: 100,
  })));
  router.post('/users', async (req, res) => {
    const { password, ...details } = validate(z.strictObject({ ...credentials.shape, role }), req.body);
    const passwordHash = await hashPassword(password);
    try {
      const user = await db.$transaction(async tx => {
        const created = await tx.operator.create({ data: { ...details, passwordHash }, select: operatorProjection });
        await audit(tx, res, 'CREATE_OPERATOR', created.email);
        return created;
      });
      res.status(201).json(user);
    } catch (error) {
      if (error.code === 'P2002') throw new HttpError(409, 'Operator already exists');
      throw error;
    }
  });
  router.put('/users/:email', async (req, res) => {
    const resource = validate(email, req.params.email);
    const { password, ...data } = validate(z.strictObject({
      role, enabled: z.boolean(), password: credentials.shape.password.optional(),
    }), req.body);
    if ((resource === actor(res) || resource === env.ADMIN_EMAIL.toLowerCase()) && (!data.enabled || data.role !== 'ADMIN')) {
      throw new HttpError(400, 'The current and bootstrap administrator must remain enabled administrators');
    }
    if (password) data.passwordHash = await hashPassword(password);
    try {
      const user = await db.$transaction(async tx => {
        const updated = await tx.operator.update({ where: { email: resource }, data, select: operatorProjection });
        await audit(tx, res, 'UPDATE_OPERATOR', resource);
        return updated;
      });
      res.json(user);
    } catch (error) {
      if (error.code === 'P2025') throw new HttpError(404, 'Operator does not exist');
      throw error;
    }
  });
  router.get('/keys', async (_req, res) => res.json(await db.apiKey.findMany({
    select: keyProjection, orderBy: { createdAt: 'desc' }, take: 100,
  })));
  router.post('/keys', async (req, res) => {
    const { label: name } = validate(z.strictObject({ label }), req.body);
    const key = issueKey();
    const entry = await db.$transaction(async tx => {
      const created = await tx.apiKey.create({ data: { label: name, digest: hashKey(key) }, select: keyProjection });
      await audit(tx, res, 'CREATE_API_KEY', created.id);
      return created;
    });
    res.status(201).json({ ...entry, key });
  });
  router.delete('/keys/:id', async (req, res) => {
    await db.$transaction(async tx => {
      const resource = validate(id, req.params.id);
      const updated = await tx.apiKey.updateMany({ where: { id: resource, revokedAt: null }, data: { revokedAt: new Date() } });
      if (updated.count) await audit(tx, res, 'REVOKE_API_KEY', resource);
    });
    res.sendStatus(204);
  });
  return router;
}
