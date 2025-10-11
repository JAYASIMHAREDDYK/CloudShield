import { test, expect } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdir } from 'node:fs/promises';

const email = process.env.ADMIN_EMAIL || 'admin@cloudshield.local';
const password = () => process.env.CLOUDSHIELD_TEST_PASSWORD ||
  execFileSync('docker', ['compose', 'exec', '-T', 'gateway', 'cat', '/run/keys/admin'], { encoding: 'utf8' }).trim();

test('operator can manage firewall rules, investigate live events, and export reports', async ({ page, request }) => {
  await page.goto('/');
  await page.getByLabel('Email', { exact: true }).fill(email);
  await page.getByLabel('Password', { exact: true }).fill(password());
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Security overview' })).toBeVisible();
  await expect(page.getByText('Live capture connected')).toBeVisible();
  await page.getByRole('link', { name: 'WAF management' }).click();
  await expect(page.getByText('SQL injection', { exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'New rule' }).click();
  const identifier = 'training-' + randomBytes(4).toString('hex');
  const sample = 'cloudshield-' + identifier;
  await page.getByLabel('Rule ID').fill(identifier);
  await page.getByLabel('Category', { exact: true }).fill('Browser training marker');
  await page.getByLabel('Literal text').fill(sample);
  await page.getByRole('button', { name: 'Apply to draft' }).click();
  await page.getByLabel('Sample', { exact: true }).fill(sample);
  await page.getByRole('button', { name: 'Test rules' }).click();
  await expect(page.getByText(identifier, { exact: true })).toHaveCount(2);
  await page.getByRole('button', { name: 'Save policy' }).click();
  await expect(page.getByText('Policy saved.')).toBeVisible();
  const normal = await request.get('/app-api/products?search=desk');
  expect(normal.status()).toBe(200);
  const blocked = await request.get('/app-api/products?search=' + sample);
  expect(blocked.status()).toBe(403);
  await page.getByRole('link', { name: 'Threat monitoring' }).click();
  await page.getByRole('textbox', { name: 'Search events' }).fill(blocked.headers()['x-request-id']);
  await page.getByRole('button', { name: 'Search', exact: true }).click();
  await expect(page.getByText('Browser training marker', { exact: true })).toBeVisible();
  const match = page.getByRole('button', { name: 'View event ' + blocked.headers()['x-request-id'], exact: true });
  await match.click();
  await expect(page.getByRole('dialog')).toBeVisible();
  await expect(page.getByText('WAF ' + identifier, { exact: true })).toBeVisible();
  if (process.env.CLOUDSHIELD_SCREENSHOTS === '1') {
    await mkdir('docs/images', { recursive: true });
    await page.screenshot({ path: 'docs/images/event-detail.png' });
  }
  await page.getByRole('button', { name: 'Close event' }).click();
  await page.getByRole('link', { name: 'Reports', exact: true }).click();
  const csv = page.waitForEvent('download');
  await page.getByRole('button', { name: 'CSV', exact: true }).click();
  expect((await csv).suggestedFilename()).toBe('cloudshield-summary.csv');
  const pdf = page.waitForEvent('download');
  await page.getByRole('button', { name: 'PDF', exact: true }).click();
  expect((await pdf).suggestedFilename()).toBe('cloudshield-summary.pdf');
  await page.getByRole('link', { name: 'WAF management' }).click();
  const rule = page.getByRole('row').filter({ hasText: identifier });
  await rule.getByRole('button', { name: 'Edit' }).click();
  await page.getByRole('button', { name: 'Remove rule' }).click();
  await page.getByRole('button', { name: 'Save policy' }).click();
  await expect(page.getByText('Policy saved.')).toBeVisible();
  await page.getByRole('link', { name: 'Overview', exact: true }).click();
  await expect(page.locator('canvas').first()).toBeVisible();
  await expect(page.getByText('Browser training marker', { exact: true }).last()).toBeVisible();
  if (process.env.CLOUDSHIELD_SCREENSHOTS === '1') {
    await page.screenshot({ path: 'docs/images/dashboard.png', fullPage: true });
  }
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole('button', { name: 'Open navigation' }).click();
  await page.getByRole('link', { name: 'Protected store' }).click();
  await expect(page.getByRole('heading', { name: 'Protected demo store' })).toBeVisible();
  const customer = 'customer-' + randomBytes(5).toString('hex') + '@example.test';
  const pass = randomBytes(18).toString('hex');
  await page.getByRole('button', { name: 'Register a demo account' }).click();
  await page.getByLabel('Display name').fill('Integration Customer');
  await page.getByLabel('Email', { exact: true }).fill(customer);
  await page.getByLabel('Password', { exact: true }).fill(pass);
  await page.getByRole('button', { name: 'Create account' }).click();
  await expect(page.getByText('Account created. Sign in to view the profile.')).toBeVisible();
  await page.getByLabel('Email', { exact: true }).fill(customer);
  await page.getByLabel('Password', { exact: true }).fill(pass);
  await page.getByRole('button', { name: 'Store sign in' }).click();
  await expect(page.getByText('Integration Customer', { exact: true })).toBeVisible();
});

test('each console view loads with its expected controls', async ({ page }) => {
  await page.goto('/');
  await page.getByLabel('Email', { exact: true }).fill(email);
  await page.getByLabel('Password', { exact: true }).fill(password());
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  const checks = [
    ['API security', 'Protected endpoints'],
    ['Traffic protection', 'Token bucket configuration'],
    ['Bot management', 'Bot scoring and exceptions'],
    ['IP management', 'Active IP blocks'],
    ['Cloud monitoring', 'Service connectivity'],
    ['Administration', 'Notification and security settings'],
    ['Notifications', 'Incident notifications'],
  ];
  for (const [link, section] of checks) {
    await page.getByRole('link', { name: link, exact: link !== 'Notifications' }).click();
    await expect(page.getByRole('heading', { name: section, exact: true })).toBeVisible();
    await expect(page.getByRole('alert')).toHaveCount(0);
  }
});
