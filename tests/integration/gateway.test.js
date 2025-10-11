import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { PostgreSqlContainer } from '@testcontainers/postgresql';
import { GenericContainer } from 'testcontainers';
import { readFile } from 'node:fs/promises';
import { randomBytes } from 'node:crypto';
import { Agent, get } from 'node:http';
import pg from 'pg';
import { createClient } from 'redis';
import request from 'supertest';
import pino from 'pino';
import { connect } from '../../prisma/connect.js';
import { PrismaClient } from '../../prisma/generated/gateway/index.js';
import { PrismaClient as StoreClient } from '../../prisma/generated/store/index.js';
import { createGateway } from '../../gateway/src/app.js';
import { createStore } from '../../protected-app/src/app.js';
import { policyStore } from '../../gateway/src/services/policy.js';
import { telemetryService } from '../../gateway/src/services/events.js';
import { healthService } from '../../gateway/src/services/health.js';
import { trafficGuard } from '../../security-service/src/traffic.js';
import { defaultPolicy } from '../../security-service/src/policy.js';

const env = {
  GATEWAY_JWT_SECRET: randomBytes(32).toString('hex'), ADMIN_EMAIL: 'operator@example.test',
  ADMIN_PASSWORD: randomBytes(18).toString('hex'), TRUSTED_PROXIES: [], CORS_ORIGINS: [], OPENAPI_ENABLED: 'true',
};
const log = pino({ level: 'silent' });
const cloud = { status: () => ({ cloudWatch: 'Disabled', s3: 'Disabled' }) };
let postgres, cache, redis, redis2, db, storeDb, store, gatewayServer, telemetry, policies, gateway, guard, snapshot, token, viewerToken;

const auth = test => test.set('Authorization', 'Bearer ' + token);
const productPath = '/app-api/products';
const wait = ms => new Promise(resolve => setTimeout(resolve, ms));

beforeAll(async () => {
  [postgres, cache] = await Promise.all([
    new PostgreSqlContainer('postgres:17').start(),
    new GenericContainer('redis:7').withExposedPorts(6379).start(),
  ]);
  const connectionString = postgres.getConnectionUri();
  const pool = new pg.Pool({ connectionString });
  for (const role of ['gateway', 'store']) {
    await pool.query(await readFile(new URL('../../prisma/' + role + '/migrations/20261208000000_initial/migration.sql', import.meta.url), 'utf8'));
  }
  await pool.end();
  const redisURL = 'redis://' + cache.getHost() + ':' + cache.getMappedPort(6379);
  redis = createClient({ url: redisURL }); redis2 = createClient({ url: redisURL });
  for (const client of [redis, redis2]) client.on('error', error => log.error(error));
  await Promise.all([redis.connect(), redis2.connect()]);
  db = connect(PrismaClient, connectionString);
  storeDb = connect(StoreClient, connectionString);
  await storeDb.product.create({ data: { id: 1, name: 'USB Hub', description: 'Test catalogue item', price: 12 } });
  const storeApp = await createStore({ db: storeDb, secret: randomBytes(32).toString('hex'), log });
  store = await new Promise(resolve => { const server = storeApp.listen(0, '127.0.0.1', () => resolve(server)); });
  env.STORE_URL = 'http://127.0.0.1:' + store.address().port;
  telemetry = telemetryService(db, log, () => {});
  policies = await policyStore(db, log);
  guard = trafficGuard(redis);
  snapshot = healthService({ db, redis, env, policies, cloud });
  const { app } = await createGateway({ db, env, policies, guard, snapshot, cloud, telemetry, log });
  gatewayServer = await new Promise(resolve => { const server = app.listen(0, '127.0.0.1', () => resolve(server)); });
  gateway = request(gatewayServer);
  const login = await gateway.post('/api/auth/login').send({ email: env.ADMIN_EMAIL, password: env.ADMIN_PASSWORD }).expect(200);
  token = login.body.token;
});

afterAll(async () => {
  snapshot?.close(); policies?.close(); await telemetry?.close();
  for (const server of [gatewayServer, store]) if (server) await new Promise(resolve => server.close(resolve));
  await Promise.all([db?.$disconnect(), storeDb?.$disconnect(), redis?.isOpen && redis.quit(), redis2?.isOpen && redis2.quit()]);
  await Promise.all([postgres?.stop(), cache?.stop()]);
});

describe('gateway with PostgreSQL, Redis and a real upstream', () => {
  it('forwards requests, protects profile access, and handles invalid schemas', async () => {
    const products = await gateway.get(productPath + '?search=USB').expect(200);
    expect(products.body[0].name).toBe('USB Hub');
    await gateway.get('/app-api/profile').expect(401);
    await gateway.post('/app-api/register').send({ email: 'invalid' }).expect(400);
    const customer = { email: 'customer@example.test', password: randomBytes(18).toString('hex') };
    await gateway.post('/app-api/register').send({ ...customer, displayName: 'Test Customer' }).expect(201);
    await gateway.post('/app-api/register').send({ ...customer, displayName: 'Test Customer' }).expect(409);
    const login = await gateway.post('/app-api/login').send(customer).expect(200);
    await gateway.get('/app-api/profile').set('Authorization', 'Bearer ' + login.body.token).expect(200);
    await auth(gateway.get('/app-api/profile')).expect(401);
    await gateway.put(productPath).send({}).expect(405);
    await gateway.post('/app-api/login').set('Content-Type', 'application/json')
      .send(JSON.stringify({ email: 'oversize@example.test', password: 'x'.repeat(17000) })).expect(413);
  });
  it('uses server-side roles for operator changes', async () => {
    const viewer = { email: 'viewer@example.test', password: randomBytes(18).toString('hex') };
    await auth(gateway.post('/api/admin/users')).send({ ...viewer, role: 'VIEWER' }).expect(201);
    viewerToken = (await gateway.post('/api/auth/login').send(viewer).expect(200)).body.token;
    const asViewer = test => test.set('Authorization', 'Bearer ' + viewerToken);
    await asViewer(gateway.get('/api/overview')).expect(200);
    await asViewer(gateway.get('/api/admin/users')).expect(403);
    await asViewer(gateway.post('/api/security/blocks')).send({ ip: '192.0.2.33', reason: 'test', seconds: 5 }).expect(403);
    await auth(gateway.put('/api/admin/users/' + viewer.email)).send({ role: 'VIEWER', enabled: false }).expect(200);
    await asViewer(gateway.get('/api/overview')).expect(401);
  });
  it('enforces API keys including immediate revocation', async () => {
    await gateway.get(productPath).set('X-API-Key', 'invalid').expect(401);
    const key = (await auth(gateway.post('/api/admin/keys')).send({ label: 'Integration key' }).expect(201)).body;
    const policy = policies.get();
    await auth(gateway.put('/api/security/policy')).send({ ...policy, policy: { ...policy.policy, requireProductKey: true } }).expect(200);
    await gateway.get(productPath).expect(401);
    await gateway.get(productPath).set('X-API-Key', key.key).expect(200);
    expect((await auth(gateway.get('/api/admin/keys'))).body[0]).not.toHaveProperty('digest');
    await auth(gateway.delete('/api/admin/keys/' + key.id)).expect(204);
    await gateway.get(productPath).set('X-API-Key', key.key).expect(401);
    await auth(gateway.put('/api/security/policy')).send({ ...policies.get(),
      policy: { ...policies.get().policy, requireProductKey: false } }).expect(200);
  });
  it('blocks a harmless custom signature, records risk and redacts sensitive inputs', async () => {
    const sample = 'cloudshield-training-marker';
    const policy = policies.get();
    const rule = { id: 'training', category: 'Local training marker', severity: 'CRITICAL', enabled: true, literal: sample };
    const altered = { ...policy.policy, rules: [...policy.policy.rules, rule] };
    await auth(gateway.put('/api/security/policy')).send({ ...policy, policy: altered }).expect(200);
    await auth(gateway.put('/api/security/policy')).send({ ...policy, policy: altered }).expect(409);
    const secret = randomBytes(20).toString('hex');
    const blocked = await gateway.get(productPath + '?search=' + sample + '&token=' + secret)
      .set('Cookie', 'user=' + secret).expect(403);
    let entry;
    await expect.poll(async () => {
      entry = await db.securityEvent.findUnique({ where: { id: blocked.headers['x-request-id'] } });
      return entry?.action;
    }).toBe('BLOCK');
    expect(entry.rules).toEqual(['training']);
    expect(entry.reasons['WAF training']).toBe(80);
    expect(JSON.stringify(entry)).not.toContain(secret);
    expect(JSON.stringify(entry)).not.toContain(sample);
    const result = await auth(gateway.get('/api/events?q=Local%20training&action=BLOCK')).expect(200);
    expect(result.body.items.some(item => item.id === entry.id)).toBe(true);
    await auth(gateway.put('/api/security/policy')).send({ ...policies.get(),
      policy: { ...altered, monitorOnly: true } }).expect(200);
    await gateway.get(productPath + '?search=' + sample).expect(200);
    await auth(gateway.put('/api/security/policy')).send({ ...policies.get(), policy: defaultPolicy() }).expect(200);
  });
  it('shares atomic limits across clients and expires automatic blocks', async () => {
    const policy = { ...defaultPolicy(), ipRate: 1, ipBurst: 3, endpointRate: 1, endpointBurst: 3,
      burstViolations: 4, blockSeconds: 5 };
    const second = trafficGuard(redis2);
    const ip = '192.0.2.50';
    const decisions = await Promise.all(Array.from({ length: 15 }, (_, i) =>
      (i % 2 ? second : guard).inspect(ip, productPath, 'GET:plain', false, policy)));
    expect(decisions.filter(item => item.code === 0)).toHaveLength(3);
    expect(decisions.filter(item => item.code === 2)).toHaveLength(1);
    expect(decisions.find(item => item.code === 2).waitMs).toBe(5000);
    expect((await second.inspect(ip, productPath, 'GET:plain', false, policy)).code).toBe(3);
    await wait(5100);
    expect((await guard.inspect(ip, productPath, 'GET:plain', false, policy)).code).toBe(0);
  });
  it('returns Retry-After for manual blocks, allows unblocks, and keeps history', async () => {
    await auth(gateway.post('/api/security/blocks')).send({ ip: '127.0.0.1', reason: 'Local test block', seconds: 8 }).expect(201);
    await gateway.get(productPath).expect(429).expect('Retry-After', /[1-8]/);
    const blocks = await auth(gateway.get('/api/blocks')).expect(200);
    expect(blocks.body.active.some(block => block.ip === '127.0.0.1')).toBe(true);
    await auth(gateway.delete('/api/security/blocks/127.0.0.1')).expect(204);
    await gateway.get(productPath).expect(200);
    expect((await auth(gateway.get('/api/blocks'))).body.history[0].releasedAt).toBeTruthy();
  });
  it('does not accumulate timeout listeners on a reused ingress socket', async () => {
    const sockets = [];
    const track = socket => sockets.push(socket);
    const agent = new Agent({ keepAlive: true, maxSockets: 1 });
    gatewayServer.on('connection', track);
    try {
      for (let i = 0; i < 15; i++) {
        const status = await new Promise((resolve, reject) => {
          get({ hostname: '127.0.0.1', port: gatewayServer.address().port, path: productPath, agent }, response => {
            response.resume().on('end', () => resolve(response.statusCode)).on('error', reject);
          }).on('error', reject);
        });
        expect(status).toBe(200);
      }
      expect(sockets).toHaveLength(1);
      expect(sockets[0].listenerCount('timeout')).toBeLessThan(4);
    } finally {
      agent.destroy();
      gatewayServer.off('connection', track);
    }
  });
  it('limits repeated failed logins and serves dashboard and both report formats', async () => {
    const p = policies.get();
    await auth(gateway.put('/api/security/policy')).send({ ...p, policy: { ...p.policy, loginFailures: 2 } }).expect(200);
    const input = { email: 'nonexistent@example.test', password: randomBytes(18).toString('hex') };
    for (let i = 0; i < 2; i++) {
      await gateway.post('/api/auth/login').send(input).expect(401);
      await wait(100);
    }
    await gateway.post('/api/auth/login').send(input).expect(429).expect('Retry-After', /\d+/);
    const overview = await auth(gateway.get('/api/overview')).expect(200);
    expect(overview.body.total).toBeGreaterThan(0);
    expect(overview.body.timeline.length).toBeGreaterThan(1);
    await auth(gateway.get('/api/reports/download/csv')).expect(200).expect('Content-Disposition', /\.csv/);
    await auth(gateway.get('/api/reports/download/pdf')).expect(200).expect('Content-Type', /pdf/);
    await auth(gateway.get('/api/health')).expect(200);
  });
});
