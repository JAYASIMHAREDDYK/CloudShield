import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';

const root = 'http://127.0.0.1:8080';
const mailpit = 'http://127.0.0.1:8025';
const recipient = 'monitor-' + randomBytes(5).toString('hex') + '@example.test';
const password = execFileSync('docker', ['compose', 'exec', '-T', 'gateway', 'cat', '/run/keys/admin'], { encoding: 'utf8' }).trim();
const request = (path, method, payload, token) => fetch(root + path, {
  method, signal: AbortSignal.timeout(10000),
  headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: 'Bearer ' + token } : {}) },
  body: payload ? JSON.stringify(payload) : undefined,
});
const login = await request('/api/auth/login', 'POST', { email: process.env.ADMIN_EMAIL || 'admin@cloudshield.local', password });
assert.equal(login.status, 200, 'Operator login');
const { token } = await login.json();
const policy = async () => (await request('/api/policy', 'GET', undefined, token)).json();
const save = async (snapshot, document) => {
  const result = await request('/api/security/policy', 'PUT', { ...snapshot, policy: document }, token);
  assert.equal(result.status, 200, 'Policy update');
  return result.json();
};
const initial = await policy();
const suffix = randomBytes(4).toString('hex');
const marker = 'cloudshield-mail-fixture-' + suffix;
const category = 'SMTP test ' + suffix;
const updated = { ...initial.policy, emailRecipient: recipient, rules: [
  ...initial.policy.rules, { id: 'smtp-' + suffix, severity: 'CRITICAL', category, enabled: true, literal: marker },
] };
await save(initial, updated);
try {
  for (let i = 0; i < 3; i++) {
    assert.equal((await request('/app-api/products?search=' + marker, 'GET')).status, 403);
  }
  let alert;
  for (let i = 0; i < 20; i++) {
    const response = await request('/api/notifications', 'GET', undefined, token);
    const notices = (await response.json()).filter(item => item.message.includes(category));
    assert.ok(notices.length <= 1, 'Repeated observations should be deduplicated');
    alert = notices.find(item => item.delivery === 'SENT');
    if (alert) break;
    await delay(1000);
  }
  assert.ok(alert, 'Expected a persisted notification and successful SMTP delivery');
  const mail = await fetch(mailpit + '/api/v1/search?query=' + encodeURIComponent('to:' + recipient));
  assert.equal(mail.status, 200);
  const inbox = await mail.json();
  assert.equal(inbox.messages?.filter(item => item.Subject === 'CloudShield · CRITICAL').length, 1);
  const ack = await request('/api/security/notifications/' + alert.id + '/read', 'PUT', undefined, token);
  assert.equal(ack.status, 204);
  console.log('SMTP verified: three WAF decisions generated one delivered, acknowledged alert in Mailpit.');
} finally {
  await save(await policy(), initial.policy);
}
