import { describe, expect, it, vi } from 'vitest';
import { defaultPolicy, policySchema } from '../../security-service/src/policy.js';
import { assess, inspect, scoreBot } from '../../security-service/src/inspection.js';
import { exemptTraffic } from '../../security-service/src/traffic.js';
import { tokens } from '../../security-service/src/auth.js';
import { clientAddress } from '../../gateway/src/middleware/inspect.js';
import { randomBytes } from 'node:crypto';

const policy = defaultPolicy();

describe('bounded inspection', () => {
  it.each([
    ['sql', { body: 'Signature vocabulary: UNION SELECT' }],
    ['xss', { body: 'Start-tag fragment <script' }],
    ['traversal', { path: '/demo/%2e%2e/' }],
    ['command', { body: 'Signature fragment ;whoami' }],
    ['headers', { headers: { hostCount: 2 } }],
    ['malformed', { query: 'label=%q1' }],
    ['method', { method: 'TRACE', expected: 'GET' }],
    ['size', { oversized: true }],
  ])('recognizes the %s signature family without executing input', (id, sample) => {
    expect(inspect(sample, policy).map(rule => rule.id)).toContain(id);
  });
  it('accepts ordinary catalogue searches and sensitive values without storing or matching them', () => {
    expect(inspect({ path: '/app-api/products', query: 'search=usb+c&password=UNION+SELECT',
      body: { displayName: 'Applicant', password: '<script sample', token: 'DROP TABLE' },
      headers: { authorization: 'Bearer DROP TABLE', cookie: 'password=DROP TABLE' } }, policy)).toEqual([]);
  });
  it('uses literal custom rules, bounded decoding, and enable toggles', () => {
    const rule = { id: 'fixture', category: 'Training sample', severity: 'HIGH', enabled: true, literal: 'demo[training]' };
    const sample = { query: 'search=demo%255Btraining%255D' };
    expect(inspect(sample, { ...policy, rules: [rule] })).toHaveLength(1);
    expect(inspect(sample, { ...policy, rules: [{ ...rule, enabled: false }] })).toEqual([]);
    expect(inspect(sample, { ...policy, rules: [{ ...rule, literal: 'demo.*' }] })).toEqual([]);
    expect(inspect({ query: 'search=demo%25255Btraining%25255D' }, { ...policy, rules: [rule] })).toEqual([]);
  });
  it('validates threshold ordering and normalizes IP allowlists', () => {
    expect(policySchema.parse({ ...policy, ipAllowlist: ['::ffff:192.0.2.6'] }).ipAllowlist).toEqual(['192.0.2.6']);
    expect(policySchema.safeParse({ ...policy, automatedBot: 70 }).success).toBe(false);
    expect(policySchema.safeParse({ ...policy, rules: policy.rules.slice(1) }).success).toBe(false);
  });
});

describe('classification and access', () => {
  it('uses behavior even with an ordinary user agent', () => {
    const sample = { frequency: 22, repeats: 15, userAgent: 'OrdinaryBrowser', accepts: '*/*' };
    const bot = scoreBot(sample, policy);
    expect(bot.classification).toBe('SUSPICIOUS');
    expect(scoreBot({ ...sample, exempt: true }, policy).classification).toBe('NORMAL');
    const findings = [{ id: 'fixture', severity: 'CRITICAL' }];
    const risk = assess(findings, bot, { ...exemptTraffic, frequency: 22, failures: 5 }, policy);
    expect(risk).toMatchObject({ score: 100, severity: 'CRITICAL', action: 'BLOCK' });
    expect(risk.reasons['Authentication failures']).toBe(30);
    expect(assess(findings, bot, exemptTraffic, { ...policy, monitorOnly: true }).action).toBe('ALERT');
    expect(assess([], bot, { ...exemptTraffic, code: 1 }, policy).action).toBe('RATE_LIMIT');
  });
  it('accepts only a single valid forwarded address from a trusted peer', () => {
    const request = { socket: { remoteAddress: '::ffff:172.29.64.10' }, headers: { 'x-forwarded-for': '192.0.2.8' } };
    expect(clientAddress(request, [])).toBe('172.29.64.10');
    expect(clientAddress(request, ['172.29.64.10'])).toBe('192.0.2.8');
    request.headers['x-forwarded-for'] = '192.0.2.8, 192.0.2.9';
    expect(clientAddress(request, ['172.29.64.10'])).toBe('172.29.64.10');
  });
  it('checks JWT key, issuer, audience, expiration, and tampering', async () => {
    const secret = randomBytes(32).toString('hex');
    const jwt = tokens('test-operator', secret, 2);
    const { token } = await jwt.issue('operator@example.test');
    expect((await jwt.verify(token)).sub).toBe('operator@example.test');
    await expect(tokens('test-store', secret).verify(token)).rejects.toMatchObject({ status: 401 });
    await expect(jwt.verify(token.slice(0, -6) + 'broken')).rejects.toMatchObject({ status: 401 });
    vi.useFakeTimers();
    try {
      vi.setSystemTime(Date.now() + 3000);
      await expect(jwt.verify(token)).rejects.toMatchObject({ status: 401 });
    } finally { vi.useRealTimers(); }
  });
});
