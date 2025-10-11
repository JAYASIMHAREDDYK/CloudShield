import express from 'express';
import { defaultPolicy } from '../../../security-service/src/policy.js';
import { getAbsoluteFSPath } from 'swagger-ui-dist';

const ref = name => ({ $ref: '#/components/schemas/' + name });
const json = schema => ({ content: { 'application/json': { schema } } });
const credentials = { type: 'object', required: ['email', 'password'], additionalProperties: false,
  properties: { email: { type: 'string', format: 'email' }, password: { type: 'string', format: 'password', minLength: 12 } } };
const descriptions = [
  ['post', '/api/auth/login', 'Authenticate a dashboard operator', null, 'Credentials'],
  ['get', '/api/me', 'Return the authenticated operator', 'operator'],
  ['get', '/api/health', 'Check stores, uptime, Node metrics and cloud integration', 'operator'],
  ['get', '/api/overview', 'Aggregate captured requests and threats', 'operator'],
  ['get', '/api/events', 'Search and paginate recorded decisions', 'operator'],
  ['get', '/api/events/{id}', 'Read one recorded decision', 'operator'],
  ['get', '/api/endpoints', 'List protected catalogue endpoints and authorization', 'operator'],
  ['get', '/api/blocks', 'List active and historical blocks', 'operator'],
  ['get', '/api/policy', 'Read current policy and revision', 'operator'],
  ['get', '/api/notifications', 'List shared operator notifications', 'operator'],
  ['get', '/api/reports', 'Read a date-filtered security summary', 'operator'],
  ['get', '/api/reports/download/{format}', 'Download a CSV or PDF summary', 'operator'],
  ['post', '/api/reports/archive/{format}', 'Archive an encrypted report in configured S3', 'operator'],
  ['put', '/api/security/policy', 'Replace policy with an expected revision (admin or analyst)', 'operator', 'PolicyUpdate'],
  ['post', '/api/security/waf/test', 'Inspect an inert text sample (admin or analyst)', 'operator', 'WafTest'],
  ['post', '/api/security/blocks', 'Manually block an address (admin or analyst)', 'operator', 'Block'],
  ['delete', '/api/security/blocks/{ip}', 'Unblock an address (admin or analyst)', 'operator'],
  ['put', '/api/security/notifications/{id}/read', 'Acknowledge a notification (admin or analyst)', 'operator'],
  ['get', '/api/admin/users', 'List users (admin)', 'operator'],
  ['post', '/api/admin/users', 'Create a user (admin)', 'operator', 'Operator'],
  ['put', '/api/admin/users/{email}', 'Edit role, status or password (admin)', 'operator', 'OperatorUpdate'],
  ['get', '/api/admin/keys', 'List catalogue API keys (admin)', 'operator'],
  ['post', '/api/admin/keys', 'Create a key, revealed once (admin)', 'operator', 'Key'],
  ['delete', '/api/admin/keys/{id}', 'Revoke a key (admin)', 'operator'],
  ['get', '/api/admin/audit', 'Read recent operator changes (admin)', 'operator'],
  ['get', '/app-api/products', 'Search the catalogue; access depends on API key policy', 'catalogue'],
  ['post', '/app-api/register', 'Create a demo store account', null, 'Registration'],
  ['post', '/app-api/login', 'Authenticate a demo store customer', null, 'Credentials'],
  ['get', '/app-api/profile', 'Read your demo store profile', 'customer'],
];
const parameter = (name, where, schema = { type: 'string' }) => ({
  name, in: where, required: where === 'path', schema,
});

export function apiSpec(policy) {
  const paths = {};
  for (const [method, path, summary, security, body] of descriptions) {
    const params = [...path.matchAll(/\{(\w+)\}/g)].map(match =>
      parameter(match[1], 'path', match[1] === 'format' ? { type: 'string', enum: ['csv', 'pdf'] } : undefined));
    if (path === '/api/events' || path === '/api/overview' || path.startsWith('/api/reports')) {
      params.push(...['from', 'to'].map(name => parameter(name, 'query', { type: 'string', format: 'date-time' })));
    }
    if (path === '/api/events') {
      params.push(...['q', 'action', 'severity', 'bot', 'ip'].map(name => parameter(name, 'query')));
      params.push(...['status', 'page', 'size'].map(name => parameter(name, 'query', { type: 'integer' })));
    }
    if (path === '/app-api/products') params.push(parameter('search', 'query'));
    const response = path.includes('/download/') ? { description: 'Report file', content: {
      'application/pdf': { schema: { type: 'string', format: 'binary' } }, 'text/csv': { schema: { type: 'string' } },
    } } : { description: 'Successful result' };
    (paths[path] ??= {})[method] = {
      summary, ...(params.length ? { parameters: params } : {}),
      security: security === 'catalogue' ? [{ catalogue: [] }, {}] : security ? [{ [security]: [] }] : [],
      ...(body ? { requestBody: { required: true, ...json(ref(body)) } } : {}),
      responses: {
        '200': response, '201': { description: 'Resource created' }, '204': { description: 'Action completed' },
        '400': { description: 'Invalid input' }, '401': { description: 'Credentials are missing or invalid' },
        '403': { description: 'WAF or access policy rejected the request' },
        '429': { description: 'Rate limited', headers: { 'Retry-After': { schema: { type: 'integer' } } } },
      },
    };
  }
  const object = (properties, required = Object.keys(properties)) => ({ type: 'object', properties, required });
  const string = { type: 'string' };
  const role = { type: 'string', enum: ['ADMIN', 'ANALYST', 'VIEWER'] };
  const jwt = { type: 'http', scheme: 'bearer', bearerFormat: 'JWT' };
  return {
    openapi: '3.1.0', info: { title: 'CloudShield API', version: '1.0.0' }, paths,
    components: {
      securitySchemes: { operator: jwt, customer: jwt, catalogue: { type: 'apiKey', name: 'X-API-Key', in: 'header' } },
      schemas: {
        Credentials: credentials,
        Registration: object({ ...credentials.properties, displayName: string }),
        Operator: object({ ...credentials.properties, role }),
        OperatorUpdate: object({ role, enabled: { type: 'boolean' }, password: credentials.properties.password }, ['role', 'enabled']),
        Block: object({ ip: string, reason: string, seconds: { type: 'integer', minimum: 5, maximum: 86400 } }),
        Key: object({ label: string }),
        WafTest: object({ sample: { type: 'string', maxLength: 1024 } }),
        PolicyUpdate: object({ revision: { type: 'integer' }, policy: { type: 'object', example: policy } }),
      },
    },
  };
}

export function swagger(app) {
  app.get('/openapi.json', (_req, res) => res.json(apiSpec(defaultPolicy())));
  const assets = getAbsoluteFSPath();
  const allowed = new Set(['/swagger-ui.css', '/swagger-ui-bundle.js']);
  const send = express.static(assets, { index: false, fallthrough: false });
  app.use('/docs/assets', (req, res, next) => allowed.has(req.path) ? send(req, res, next) : res.sendStatus(404));
  app.get('/docs/init.js', (_req, res) => res.type('application/javascript').send(
    'SwaggerUIBundle({url:"/openapi.json",dom_id:"#swagger",persistAuthorization:false});'));
  app.get(['/docs', '/docs/'], (_req, res) => {
    res.set('Content-Security-Policy', "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'");
    res.type('html').send('<!doctype html><html lang="en"><meta charset="utf-8"><title>CloudShield API</title>'
      + '<link rel="stylesheet" href="/docs/assets/swagger-ui.css"><div id="swagger"></div>'
      + '<script src="/docs/assets/swagger-ui-bundle.js"></script><script src="/docs/init.js"></script></html>');
  });
}
