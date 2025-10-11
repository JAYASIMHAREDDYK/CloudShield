import express from 'express';
import helmet from 'helmet';
import { z } from 'zod';
import { bearer, credentials, dummyHash, hashPassword, tokens, verifyPassword } from '../../security-service/src/auth.js';
import { errors, HttpError, validate } from '../../security-service/src/http.js';

const registration = z.strictObject({ ...credentials.shape, displayName: z.string().trim().min(1).max(80) });
const catalogue = z.strictObject({ search: z.string().max(100).default('') });

export async function createStore({ db, secret, log }) {
  const app = express();
  const jwt = tokens('cloudshield-store', secret);
  const fallback = await dummyHash();
  app.disable('x-powered-by');
  app.set('case sensitive routing', true);
  app.set('strict routing', true);
  app.use(helmet());
  app.use(express.json({ limit: 32768, inflate: false, strict: true }));
  app.get('/health', async (_req, res) => {
    await db.$queryRaw`SELECT 1`;
    res.json({ status: 'UP' });
  });
  app.post('/app-api/register', async (req, res) => {
    const { password, ...data } = validate(registration, req.body);
    try {
      const customer = await db.customer.create({
        data: { ...data, passwordHash: await hashPassword(password) },
        select: { email: true, displayName: true },
      });
      res.status(201).json(customer);
    } catch (error) {
      if (error.code === 'P2002') throw new HttpError(409, 'Account already exists');
      throw error;
    }
  });
  app.post('/app-api/login', async (req, res) => {
    const { email, password } = validate(credentials, req.body);
    const user = await db.customer.findUnique({ where: { email } });
    const verified = await verifyPassword(user?.passwordHash ?? fallback, password);
    if (!verified || !user) throw new HttpError(401, 'Invalid credentials');
    res.set('Cache-Control', 'no-store').json(await jwt.issue(user.email));
  });
  app.get('/app-api/profile', async (req, res) => {
    const { sub: email } = await jwt.verify(bearer(req));
    const user = await db.customer.findUnique({ where: { email }, select: { email: true, displayName: true } });
    if (!user) throw new HttpError(401, 'Authentication required');
    res.set('Cache-Control', 'no-store').json(user);
  });
  app.get('/app-api/products', async (req, res) => {
    const { search } = validate(catalogue, req.query);
    const products = await db.product.findMany({
      where: { name: { contains: search.replace(/[\\%_]/g, '\\$&'), mode: 'insensitive' } },
      take: 50, orderBy: { id: 'asc' },
    });
    res.json(products);
  });
  app.use((_req, _res, next) => next(new HttpError(404, 'Endpoint not found')));
  app.use(errors(log));
  return app;
}
