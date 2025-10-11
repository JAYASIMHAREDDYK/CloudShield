import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { performance } from 'node:perf_hooks';
import { setTimeout as wait } from 'node:timers/promises';
import { inspect } from '../security-service/src/inspection.js';
import { defaultPolicy } from '../security-service/src/policy.js';

const password = execFileSync('docker', ['compose', 'exec', '-T', 'gateway', 'cat', '/run/keys/admin'], { encoding: 'utf8' }).trim();
const base = 'http://127.0.0.1:8080';
const marker = 'cloudshield-benchmark-marker';
const catalogue = '/app-api/products?search=USB';
const request = (path, settings = {}) => fetch(base + path, { ...settings, signal: AbortSignal.timeout(10000) });
const login = await request('/api/auth/login', {
  method: 'POST', headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ email: process.env.ADMIN_EMAIL || 'admin@cloudshield.local', password }),
});
assert.equal(login.status, 200);
const { token } = await login.json();
const headers = { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' };
async function read() {
  const response = await request('/api/policy', { headers });
  assert.equal(response.status, 200);
  return response.json();
}
async function replace(policy) {
  const current = await read();
  const response = await request('/api/security/policy', {
    method: 'PUT', headers, body: JSON.stringify({ revision: current.revision, policy }),
  });
  assert.equal(response.status, 200);
  await response.arrayBuffer();
}
const quantile = (values, q) => {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.ceil(sorted.length * q) - 1];
};
const initial = (await read()).policy;
const high = { ...initial, requireProductKey: false, ipRate: 400, ipBurst: 400, endpointRate: 400,
  endpointBurst: 400, globalEndpointRate: 1000, burstViolations: 100 };
const bulk = String.raw`
import { performance } from 'node:perf_hooks';
const output = {};
for (const [label, root] of [['upstream','http://protected-app:8081'], ['gateway','http://127.0.0.1:8080']]) {
  const get = () => fetch(root + '/app-api/products?search=USB', { signal: AbortSignal.timeout(4000) });
  for (let i = 0; i < 8; i++) await (await get()).arrayBuffer();
  const data = [];
  const start = performance.now();
  await Promise.all(Array.from({ length: 5 }, async () => {
    for(let i = 0; i < 20; i++) {
      const mark = performance.now();
      const res = await get();
      await res.arrayBuffer();
      data.push({ status: res.status, ms: performance.now() - mark });
    }
  }));
  output[label] = { elapsedMs: performance.now() - start, data };
}
console.log(JSON.stringify(output));
`;

const report = { date: new Date().toISOString(), node: process.version, fixture: {}, sample: {} };
try {
  await replace({ ...high, rules: [...high.rules, { id: 'benchmark', category: 'Benchmark marker',
    severity: 'HIGH', enabled: true, literal: marker }] });
  const benchmark = JSON.parse(execFileSync('docker', ['compose', 'exec', '-T', 'gateway', 'node', '--input-type=module'],
    { input: bulk, encoding: 'utf8' }));
  for (const [name, run] of Object.entries(benchmark)) {
    const timings = run.data.map(item => item.ms);
    report.sample[name] = { requests: timings.length, concurrency: 5, ok: run.data.filter(item => item.status === 200).length,
      requestsPerSecond: timings.length * 1000 / run.elapsedMs, p50Ms: quantile(timings, .5), p95Ms: quantile(timings, .95) };
    assert.equal(report.sample[name].ok, 100, name + ' requests succeeded');
  }
  report.overhead = { p50Ms: report.sample.gateway.p50Ms - report.sample.upstream.p50Ms,
    p95Ms: report.sample.gateway.p95Ms - report.sample.upstream.p95Ms };
  const sensitive = [
    { path: '/example/%2e%2e/' }, { body: 'token boundary UNION SELECT' }, { body: 'tag stem <script' },
    { body: 'command boundary ;whoami' }, { headers: { hostCount: 2 } }, { query: 'field=%q1' },
    { method: 'PATCH', expected: 'GET' }, { oversized: true },
  ];
  const benign = ['USB-C hub', 'drop cloth', 'onload timing', 'select a table', 'paper&ink', 'A+B', 'script notes', 'balance report'];
  const p = defaultPolicy();
  const tp = sensitive.filter(sample => inspect(sample, p).length).length;
  const fp = benign.filter(value => inspect({ query: 'search=' + encodeURIComponent(value) }, p).length).length;
  report.fixture = { positives: sensitive.length, negatives: benign.length, tp, fp,
    fn: sensitive.length - tp, tn: benign.length - fp, detectionRate: tp / sensitive.length,
    falsePositiveRate: fp / benign.length, falseNegativeRate: (sensitive.length - tp) / sensitive.length };
  let detected = 0, allowed = 0;
  for (let i = 0; i < 8; i++) {
    const denied = await request(catalogue.replace('USB', marker), { headers: { 'User-Agent': 'CloudShield-Verification' } });
    await denied.arrayBuffer();
    if (denied.status === 403) detected++;
    const normal = await request(catalogue, { headers: { 'User-Agent': 'CloudShield-Verification' } });
    await normal.arrayBuffer();
    if (normal.status === 200) allowed++;
  }
  report.gatewayFixture = { detected, allowed, expectedEach: 8 };
  assert.equal(detected, 8);
  assert.equal(allowed, 8);
  await wait(2300);
  await replace({ ...high, ipRate: 1, ipBurst: 4, endpointRate: 1, endpointBurst: 4 });
  const start = performance.now();
  const results = await Promise.all(Array.from({ length: 12 }, async () => {
    const response = await request(catalogue);
    await response.arrayBuffer();
    return { status: response.status, retry: response.headers.get('retry-after') };
  }));
  const elapsedMs = performance.now() - start;
  const accepted = results.filter(item => item.status === 200).length;
  const limited = results.filter(item => item.status === 429 && Number(item.retry) >= 1).length;
  report.rateLimit = { expectedAllowed: 4, expectedLimited: 8, accepted, limited, elapsedMs,
    outcomeCountAccuracy: (Math.min(accepted, 4) + Math.min(limited, 8)) / 12 };
  assert.equal(accepted, 4);
  assert.equal(limited, 8);
} finally {
  await replace(initial);
}
console.log(JSON.stringify(report, null, 2));
