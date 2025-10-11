import { severity } from './policy.js';

const MAX_TEXT = 32768;
const MAX_FIELDS = 256;
// These fixed patterns contain bounded repetitions. Custom rules compare literal substrings.
const signatures = {
  sql: /\bunion\s{1,16}select\b|\bor\s{1,8}['"]?1['"]?\s{0,8}=\s{0,8}['"]?1\b|\bdrop\s{1,16}table\b/,
  xss: /<\s{0,8}script\b|javascript\s{0,8}:|\bon(?:error|load)\s{0,8}=/,
  traversal: /(?:^|[/\\])\.\.(?:[/\\]|$)/,
  command: /[;&|]\s{0,8}(?:sh|bash|cmd(?:\.exe)?|powershell|whoami)\b|\$\(/,
};
const secret = /password|token|authorization|cookie|secret|api[-_]?key|credential/i;
const methods = new Set(['GET', 'HEAD', 'POST', 'PUT', 'DELETE', 'OPTIONS']);

export function normalize(value = '') {
  let result = value.slice(0, MAX_TEXT);
  for (let pass = 0; pass < 2 && result.includes('%'); pass++) {
    try {
      const decoded = decodeURIComponent(result);
      if (decoded === result) break;
      result = decoded;
    } catch { break; }
  }
  return result.toLowerCase();
}

function bodyFields(body) {
  const fields = [];
  const pending = [{ value: body, depth: 0 }];
  while (pending.length && fields.length < MAX_FIELDS) {
    const { value, depth } = pending.pop();
    if (typeof value === 'string') fields.push(value.toLowerCase());
    if (depth < 8 && value && typeof value === 'object') {
      for (const [key, child] of Object.entries(value).slice(0, MAX_FIELDS)) {
        if (!secret.test(key) && pending.length + fields.length < MAX_FIELDS) {
          pending.push({ value: child, depth: depth + 1 });
        }
      }
    }
  }
  return fields;
}

export function inspect({ path = '/', query = '', body, headers = {}, method = 'GET', expected, oversized }, policy) {
  const values = [normalize(path), ...bodyFields(body)];
  const fields = query.slice(0, MAX_TEXT).split('&', MAX_FIELDS);
  for (const field of fields) {
    const separator = field.indexOf('=');
    const key = separator < 0 ? '' : normalize(field.slice(0, separator));
    if (!secret.test(key)) values.push(normalize(field.slice(separator + 1).replaceAll('+', ' ')));
  }
  for (const name of ['user-agent', 'referer', 'content-type']) {
    const value = headers[name];
    if (typeof value === 'string') values.push(normalize(value.slice(0, 2048)));
  }
  const special = {
    headers: Boolean(headers['transfer-encoding'] && headers['content-length'])
      || Number(headers.hostCount) > 1 || Boolean(headers['content-encoding'] && headers['content-encoding'] !== 'identity'),
    malformed: /%(?![\da-f]{2})/i.test(path + query) || values.some(value => /[\u0000\r]/u.test(value)),
    method: !methods.has(method) || Boolean(expected && method !== expected && method !== 'OPTIONS'
      && !(method === 'HEAD' && expected === 'GET')),
    size: Boolean(oversized),
  };
  return policy.rules.filter(rule => rule.enabled && (
    rule.literal !== null ? values.some(value => value.includes(rule.literal.toLowerCase())) :
    Object.hasOwn(special, rule.id) ? special[rule.id] : values.some(value => signatures[rule.id]?.test(value))
  )).map(({ id, category, severity }) => ({ id, category, severity }));
}

export function scoreBot({ frequency = 0, repeats = 0, userAgent, accepts, exempt }, policy) {
  const reasons = {};
  if (!exempt) {
    if (frequency >= 20) reasons['High request frequency'] = 25;
    if (repeats >= 12) reasons['Repeated endpoint and request shape'] = 25;
    if (!userAgent) reasons['Missing user agent'] = 15;
    else if (/^(curl|wget|python-requests|headless)/i.test(userAgent)) reasons['Automation user agent'] = 15;
    if (!accepts) reasons['Missing accept header'] = 10;
  }
  const score = Object.values(reasons).reduce((sum, points) => sum + points, 0);
  const classification = score >= policy.highBot ? 'HIGH_RISK' : score >= policy.suspiciousBot ? 'SUSPICIOUS'
    : score >= policy.automatedBot ? 'AUTOMATED' : 'NORMAL';
  return { score, classification, reasons };
}

export function assess(findings, bot, traffic, policy, failure = false) {
  const reasons = Object.fromEntries(findings.map(rule => ['WAF ' + rule.id, severity[rule.severity]]));
  for (const [key, value] of Object.entries(bot.reasons)) reasons[key] = Math.floor(value / 2);
  if (traffic.frequency >= 20) reasons['Traffic burst'] = 10;
  const failures = traffic.failures + Number(failure);
  if (failures) reasons['Authentication failures'] = Math.min(failures, 5) * 6;
  if (traffic.code === 1 || traffic.code === 2) reasons['Rate threshold exceeded'] = 35;
  if (traffic.code === 3) reasons['IP block active'] = 80;
  const score = Math.min(100, Object.values(reasons).reduce((sum, points) => sum + points, 0));
  const level = score <= 25 ? 'LOW' : score <= 50 ? 'MEDIUM' : score <= 75 ? 'HIGH' : 'CRITICAL';
  const action = traffic.code === 3 ? 'BLOCK' : traffic.code ? 'RATE_LIMIT'
    : !policy.monitorOnly && findings.length > 0 && score >= policy.blockScore ? 'BLOCK'
      : findings.length || score >= policy.alertScore || failure ? 'ALERT' : 'ALLOW';
  return { score, severity: level, action, reasons };
}
