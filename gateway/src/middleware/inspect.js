import express from 'express';
import { performance } from 'node:perf_hooks';
import { randomUUID } from 'node:crypto';
import { createProxyMiddleware } from 'http-proxy-middleware';
import { assess, inspect, scoreBot } from '../../../security-service/src/inspection.js';
import { endpoints, ipSchema } from '../../../security-service/src/policy.js';
import { exemptTraffic } from '../../../security-service/src/traffic.js';
import { HttpError } from '../../../security-service/src/http.js';

const methods = new Set(['GET', 'HEAD', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'PATCH', 'TRACE', 'CONNECT']);
const parseRaw = express.raw({ type: () => true, limit: 32768, inflate: false });
const utf8 = new TextDecoder('utf-8', { fatal: true });
const own = (object, key) => Object.hasOwn(object, key);

export function clientAddress(request, trustedProxies) {
  const peer = ipSchema.safeParse(request.socket.remoteAddress?.split('%', 1)[0]);
  const direct = peer.success ? peer.data : '0.0.0.0';
  if (trustedProxies.includes(direct)) {
    const header = ipSchema.safeParse(request.headers['x-forwarded-for']);
    if (header.success) return header.data;
  }
  return direct;
}

export function correlate(_req, res, next) {
  res.locals.requestId = randomUUID();
  res.set('X-Request-ID', res.locals.requestId);
  next();
}

function recordOnFinish(res, { telemetry, guard, state }) {
  res.once('finish', () => {
    const { policy, endpoint, ip, method, started, traffic, bot, findings, inspectionMicros, actionOverride } = state;
    const status = res.statusCode;
    const failed = state.login && status === 401;
    if (failed) void guard.authFailure(ip).catch(() => telemetry.authCounterFailure());
    const risk = assess(findings, bot, traffic, policy, status === 401);
    const action = actionOverride || (status === 401 || status === 403 ? 'BLOCK' : risk.action);
    const category = findings[0]?.category ?? (status === 401 ? 'Authentication failure'
      : traffic.code ? 'Traffic protection' : action === 'BLOCK' ? 'Access control'
        : risk.action === 'ALERT' ? 'Bot activity' : 'Normal traffic');
    telemetry.enqueue({
      id: res.locals.requestId, occurredAt: new Date(), ip, endpoint, method, category,
      score: risk.score, severity: risk.severity, rules: findings.map(rule => rule.id), reasons: risk.reasons,
      action, status, latencyMs: performance.now() - started, inspectionMicros, bot: bot.classification, botScore: bot.score,
    }, traffic.code === 2 ? traffic.waitMs : 0, policy);
  });
}

function structuralError(req, state) {
  const length = req.get('content-length');
  if (Number(length) > (state.store ? state.policy.maxBodyBytes : 32768)) return 413;
  if (req.get('content-encoding') && req.get('content-encoding') !== 'identity') return 415;
  if (state.path.length > 2048 || state.query.length > 4096) return 414;
  if (state.expected && state.method !== state.expected && state.method !== 'OPTIONS'
      && !(state.method === 'HEAD' && state.expected === 'GET')) return 405;
  return 0;
}

function reject(status, res, state) {
  state.actionOverride = 'BLOCK';
  if (status === 405) res.set('Allow', state.expected === 'GET' ? 'GET, HEAD, OPTIONS' : state.expected + ', OPTIONS');
  if (status === 429) {
    res.set('Retry-After', String(Math.max(1, Math.ceil(state.traffic.waitMs / 1000))));
    state.actionOverride = state.traffic.code === 3 ? 'BLOCK' : 'RATE_LIMIT';
  }
  const messages = {
    400: 'Invalid request', 403: 'Blocked by CloudShield', 404: 'Endpoint not found',
    405: 'Method not allowed', 413: 'Request body is too large', 414: 'Request target is too long',
    415: 'Use an uncompressed JSON body', 429: 'Too many requests', 503: 'Traffic protection is unavailable',
  };
  res.status(status).json({ error: messages[status], requestId: res.locals.requestId });
}

export function protect({ policies, guard, telemetry, trustedProxies }) {
  return async (req, res, next) => {
    const mark = performance.now();
    const separator = req.originalUrl.indexOf('?');
    const path = separator < 0 ? req.originalUrl : req.originalUrl.slice(0, separator);
    const query = separator < 0 ? '' : req.originalUrl.slice(separator + 1);
    const store = path === '/app-api' || path.startsWith('/app-api/');
    if (!store && !path.startsWith('/api/')) return next();
    const policy = policies.get().policy;
    const ip = clientAddress(req, trustedProxies);
    const known = own(endpoints, path);
    const login = path === '/api/auth/login' || path === '/app-api/login';
    const endpoint = known || login ? path : store ? '/app-api/{unknown}' : '/api/{operations}';
    const method = methods.has(req.method) ? req.method : 'OTHER';
    const expected = known ? endpoints[path].method : login ? 'POST' : undefined;
    const state = {
      policy, ip, endpoint, method, path, query, started: mark, login, store, expected,
      bot: { score: 0, classification: 'NORMAL', reasons: {} }, findings: [], traffic: exemptTraffic,
      inspectionMicros: 0,
    };
    res.locals.inspection = state;
    recordOnFinish(res, { telemetry, guard, state });

    // Authenticated operators can always investigate or lift a block. Login still has its own threshold.
    const bypass = (!store && !login) || policy.ipAllowlist.includes(ip);
    if (!bypass) {
      const queryShape = query ? 'query' : 'plain';
      const shape = method + ':' + queryShape;
      try {
        state.traffic = await guard.inspect(ip, endpoint, shape, login, policy);
      } catch {
        return reject(503, res, state);
      }
    }
    state.bot = scoreBot({ ...state.traffic, userAgent: req.get('user-agent'), accepts: req.get('accept'),
      exempt: policy.botAllowlist.includes(ip) || !store }, policy);
    const basicError = structuralError(req, state);
    const inspectRequest = body => inspect({
      path, query, method, expected, body, oversized: basicError === 413,
      headers: { ...req.headers, hostCount: req.headersDistinct.host?.length || 0 },
    }, policy);
    if (state.traffic.code || basicError) {
      if (basicError) state.findings = inspectRequest();
      state.inspectionMicros = (performance.now() - mark) * 1000;
      return reject(state.traffic.code ? 429 : basicError, res, state);
    }
    parseRaw(req, res, error => {
      if (error) {
        if (error.status === 413) state.findings = inspect({ path, oversized: true }, policy);
        state.inspectionMicros = (performance.now() - mark) * 1000;
        return next(error);
      }
      const bytes = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
      if (bytes.length > (store ? policy.maxBodyBytes : 32768)) {
        state.findings = inspect({ path, oversized: true }, policy);
        state.inspectionMicros = (performance.now() - mark) * 1000;
        return reject(413, res, state);
      }
      if (bytes.length && (!req.is('application/json') || method === 'GET' || method === 'HEAD')) {
        return reject(415, res, state);
      }
      let parsed;
      if (bytes.length) {
        try { parsed = JSON.parse(utf8.decode(bytes)); } catch {
          state.findings = inspect({ path: '/\u0000' }, policy);
          state.inspectionMicros = (performance.now() - mark) * 1000;
          return reject(400, res, state);
        }
      }
      if (!policy.ipAllowlist.includes(ip) && !policy.wafAllowlist.includes(path)) {
        // Operator rules and test samples can contain the very literals under inspection.
        state.findings = inspectRequest(store ? parsed : undefined);
      }
      state.inspectionMicros = (performance.now() - mark) * 1000;
      if (assess(state.findings, state.bot, state.traffic, policy).action === 'BLOCK') return reject(403, res, state);
      if (store && !known) return reject(404, res, state);
      req.inspectedBody = bytes;
      req.body = parsed;
      return next();
    });
  };
}

export function storeProxy(target) {
  const proxy = createProxyMiddleware({
    target, changeOrigin: true, xfwd: false, timeout: 9500, proxyTimeout: 8000,
    on: {
      proxyReq(upstream, req, res) {
        const permitted = new Set(['host', 'accept', 'user-agent', 'authorization', 'content-type']);
        const hopByHop = new Set((req.get('connection') ?? '').toLowerCase().split(',').map(name => name.trim()));
        for (const name of upstream.getHeaderNames()) {
          if (name !== 'host' && (!permitted.has(name) || hopByHop.has(name))) upstream.removeHeader(name);
        }
        upstream.setHeader('X-Request-ID', res.locals.requestId);
        upstream.setHeader('Content-Length', req.inspectedBody.length);
        if (req.inspectedBody.length) upstream.write(req.inspectedBody);
      },
      proxyRes(upstream) {
        delete upstream.headers['set-cookie'];
      },
      error(_error, _req, res) {
        if (res.headersSent) return res.destroy();
        res.status(502).json({ error: 'The protected app is unavailable', requestId: res.locals.requestId });
      },
    },
  });
  return (req, res, next) => {
    if (req.method === 'OPTIONS') return res.set('Allow', 'GET, HEAD, POST, OPTIONS').sendStatus(204);
    if (!res.locals.inspection?.store) return next(new HttpError(404, 'Endpoint not found'));
    return proxy(req, res, next);
  };
}
