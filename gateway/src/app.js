import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import { HttpError, errors } from '../../security-service/src/http.js';
import { protect, correlate, storeProxy } from './middleware/inspect.js';
import { adminRoutes, operatorActions } from './controllers/admin.js';
import { eventRoutes } from './controllers/events.js';
import { operatorAuth, verifyProductKey } from './controllers/auth.js';
import { reportRoutes } from './controllers/reports.js';
import { swagger } from './config/openapi.js';

export async function createGateway(deps) {
  const { db, env, policies, guard, snapshot, telemetry, log } = deps;
  const app = express();
  const operators = await operatorAuth(db, env);
  app.disable('x-powered-by');
  app.set('case sensitive routing', true);
  app.set('strict routing', true);
  app.use(correlate);
  app.use(helmet({ contentSecurityPolicy: { directives: { defaultSrc: ["'none'"], frameAncestors: ["'none'"] } } }));
  app.use(cors({
    origin: env.CORS_ORIGINS,
    methods: ['GET', 'HEAD', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Authorization', 'Content-Type', 'X-API-Key'],
    exposedHeaders: ['X-Request-ID', 'Retry-After', 'Content-Disposition'], maxAge: 300,
  }));
  app.get('/health', async (_req, res) => {
    const { status } = await snapshot();
    res.status(status === 'UP' ? 200 : 503).json({ status });
  });
  app.get('/metrics', async (req, res, next) => {
    const peer = req.socket.remoteAddress;
    if (!['::1', '127.0.0.1', '::ffff:127.0.0.1'].includes(peer)) return next(new HttpError(404, 'Endpoint not found'));
    res.type(telemetry.registry.contentType).send(await telemetry.registry.metrics());
  });
  if (env.OPENAPI_ENABLED === 'true' || (env.OPENAPI_ENABLED !== 'false' && env.NODE_ENV !== 'production')) {
    swagger(app, policies);
  }
  app.use((req, res, next) => {
    if (req.path.startsWith('/api/')) res.set('Cache-Control', 'no-store');
    next();
  });
  app.use(protect({ policies, guard, telemetry, trustedProxies: env.TRUSTED_PROXIES }));
  app.use('/api/auth', operators.routes);
  app.use('/api', operators.require);
  app.use('/api/admin', adminRoutes(deps));
  app.use('/api/security', operatorActions(deps));
  app.use('/api/reports', reportRoutes(deps));
  app.use('/api', eventRoutes(deps));
  app.all('/app-api/products', verifyProductKey(db, policies));
  const proxy = storeProxy(env.STORE_URL);
  app.use((req, res, next) => res.locals.inspection?.store ? proxy(req, res, next) : next());
  app.use((_req, _res, next) => next(new HttpError(404, 'Endpoint not found')));
  app.use(errors(log));
  return { app, operators };
}
