import { createHash, randomBytes } from 'node:crypto';
import { Router } from 'express';
import { bearer, credentials, dummyHash, hashPassword, tokens, verifyPassword } from '../../../security-service/src/auth.js';
import { HttpError, validate } from '../../../security-service/src/http.js';

export const operatorProjection = { email: true, role: true, enabled: true };
export const hashKey = value => createHash('sha256').update(value).digest('hex');
export const issueKey = () => 'csk_' + randomBytes(32).toString('base64url');

export async function operatorAuth(db, env) {
  const root = env.ADMIN_EMAIL.toLowerCase();
  if (env.ADMIN_PASSWORD && !(await db.operator.findUnique({ where: { email: root } }))) {
    await db.operator.createMany({
      data: [{ email: root, role: 'ADMIN', passwordHash: await hashPassword(env.ADMIN_PASSWORD) }], skipDuplicates: true,
    });
  }
  if (!(await db.operator.count({ where: { role: 'ADMIN', enabled: true } }))) {
    throw new Error('Initialize an admin account before starting the gateway');
  }
  const jwt = tokens('cloudshield-ops', env.GATEWAY_JWT_SECRET);
  const fallback = await dummyHash();
  const auth = async token => {
    const claims = await jwt.verify(token);
    const user = await db.operator.findUnique({ where: { email: claims.sub }, select: operatorProjection });
    if (!user?.enabled) throw new HttpError(401, 'Authentication required');
    return { user, expiry: claims.exp };
  };
  const routes = Router({ caseSensitive: true, strict: true });
  routes.post('/login', async (req, res) => {
    const { email, password } = validate(credentials, req.body);
    const user = await db.operator.findUnique({ where: { email } });
    const matched = await verifyPassword(user?.passwordHash ?? fallback, password);
    if (!matched || !user?.enabled) throw new HttpError(401, 'Invalid credentials');
    res.json({ ...(await jwt.issue(email)), user: { email, role: user.role, enabled: true } });
  });
  return { auth, routes, require: async (req, res, next) => {
    res.locals.user = (await auth(bearer(req))).user;
    next();
  } };
}

export function roles(...allowed) {
  return (_req, res, next) => allowed.includes(res.locals.user.role)
    ? next() : next(new HttpError(403, 'Insufficient role'));
}

export function verifyProductKey(db, policies) {
  return async (req, _res, next) => {
    if (req.method === 'OPTIONS') return next();
    const key = req.get('x-api-key');
    if (key || policies.get().policy.requireProductKey) {
      if (!key || !/^csk_[A-Za-z0-9_-]{43}$/.test(key)) throw new HttpError(401, 'A valid catalogue API key is required');
      const match = await db.apiKey.findUnique({ where: { digest: hashKey(key) }, select: { revokedAt: true } });
      if (!match || match.revokedAt) throw new HttpError(401, 'A valid catalogue API key is required');
    }
    next();
  };
}
