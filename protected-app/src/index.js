import { createServer } from 'node:http';
import pino from 'pino';
import { z } from 'zod';
import { connect } from '../../prisma/connect.js';
import { PrismaClient } from '../../prisma/generated/store/index.js';
import { boundedServer } from '../../security-service/src/http.js';
import { createStore } from './app.js';

const env = z.object({ DATABASE_URL: z.url(), STORE_JWT_SECRET: z.string().min(32) }).parse(process.env);
const log = pino({ name: 'protected-store' });
const db = connect(PrismaClient, env.DATABASE_URL);
await db.$connect();
const products = [
  [1, 'Research Notebook', 'Lay-flat notebook for engineering notes.', '12.00'],
  [2, 'USB-C Travel Hub', 'Four ports in an aluminum enclosure.', '42.50'],
  [3, 'Network Cable Kit', 'Three individually marked Cat 6 cables.', '18.75'],
  [4, 'Desk Stand', 'Adjustable stand for a laptop or tablet.', '34.00'],
];
await db.product.createMany({
  data: products.map(([id, name, description, price]) => ({ id, name, description, price })), skipDuplicates: true,
});
const server = boundedServer(createServer(await createStore({ db, secret: env.STORE_JWT_SECRET, log })));
server.listen(8081, '0.0.0.0', () => log.info('Protected store listening on the private network'));
for (const signal of ['SIGTERM', 'SIGINT']) {
  process.once(signal, () => {
    setTimeout(() => process.exit(1), 11000).unref();
    server.close(async () => { await db.$disconnect(); process.exit(0); });
  });
}
