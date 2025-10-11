import ipaddr from 'ipaddr.js';
import { z } from 'zod';

export const endpoints = Object.freeze({
  '/app-api/products': { method: 'GET', access: 'PUBLIC_OR_API_KEY' },
  '/app-api/register': { method: 'POST', access: 'PUBLIC' },
  '/app-api/login': { method: 'POST', access: 'PUBLIC' },
  '/app-api/profile': { method: 'GET', access: 'CUSTOMER_JWT' },
});

export const severity = Object.freeze({ LOW: 15, MEDIUM: 30, HIGH: 55, CRITICAL: 80 });
const builtIn = {
  sql: 'SQL injection', xss: 'Cross-site scripting', traversal: 'Path traversal',
  command: 'Command injection', headers: 'Suspicious headers', malformed: 'Malformed request',
  method: 'Unexpected method', size: 'Oversized request',
};
export const ipSchema = z.string().max(45)
  .refine(ip => !ip.includes('%') && (ipaddr.IPv4.isValidFourPartDecimal(ip) || ipaddr.IPv6.isValid(ip)),
    'Use a valid IPv4 or IPv6 address')
  .transform(ip => ipaddr.process(ip).toString());
const n = (max, min = 1) => z.number().int().min(min).max(max);
const rules = z.array(z.strictObject({
  id: z.string().regex(/^[a-z][a-z0-9_-]{0,39}$/),
  category: z.string().trim().min(1).max(70).regex(/^[\p{L}\p{N} _.-]+$/u),
  severity: z.enum(Object.keys(severity)),
  enabled: z.boolean(),
  literal: z.string().trim().min(3).max(100).nullable(),
})).max(32).superRefine((list, ctx) => {
  const ids = new Set(list.map(rule => rule.id));
  if (ids.size !== list.length || Object.keys(builtIn).some(id => !ids.has(id))
      || list.some(rule => Object.hasOwn(builtIn, rule.id) !== (rule.literal === null))) {
    ctx.addIssue({ code: 'custom', message: 'Keep built-in IDs and give custom rules unique IDs and literals' });
  }
});

export const policySchema = z.strictObject({
  monitorOnly: z.boolean(), requireProductKey: z.boolean(),
  ipRate: n(10000), ipBurst: n(10000), endpointRate: n(10000), endpointBurst: n(10000),
  globalEndpointRate: n(30000), burstViolations: n(1000, 2), blockSeconds: n(86400, 5), loginFailures: n(30, 2),
  alertScore: n(100), blockScore: n(100), automatedBot: n(75), suspiciousBot: n(75), highBot: n(75),
  maxBodyBytes: n(32768, 1024), retentionDays: n(365),
  notificationScore: n(100), repeatedAlerts: n(100, 2), emailRecipient: z.union([z.email().max(254), z.literal('')]),
  ipAllowlist: z.array(ipSchema).max(100), botAllowlist: z.array(ipSchema).max(100),
  wafAllowlist: z.array(z.enum(Object.keys(endpoints))).max(4), rules,
}).refine(p => p.alertScore <= p.blockScore && p.automatedBot < p.suspiciousBot && p.suspiciousBot < p.highBot,
  'Risk and bot thresholds must be in ascending order');

export function defaultPolicy() {
  return {
    monitorOnly: false, requireProductKey: false,
    ipRate: 30, ipBurst: 60, endpointRate: 15, endpointBurst: 30, globalEndpointRate: 240,
    burstViolations: 18, blockSeconds: 45, loginFailures: 5,
    alertScore: 26, blockScore: 51, automatedBot: 20, suspiciousBot: 40, highBot: 60,
    maxBodyBytes: 16384, retentionDays: 14, notificationScore: 76, repeatedAlerts: 4, emailRecipient: '',
    ipAllowlist: [], botAllowlist: [], wafAllowlist: [],
    rules: Object.entries(builtIn).map(([id, category]) => ({
      id, category, severity: id === 'command' ? 'CRITICAL' : 'HIGH', enabled: true, literal: null,
    })),
  };
}
