import { PrismaPg } from '@prisma/adapter-pg';

export function connect(PrismaClient, connectionString) {
  return new PrismaClient({
    adapter: new PrismaPg({
      connectionString, max: 12, connectionTimeoutMillis: 2000,
      idleTimeoutMillis: 10000, statement_timeout: 5000,
    }),
  });
}
