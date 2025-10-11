import { createServer } from 'node:http';
import pino from 'pino';
import { createClient } from 'redis';
import { connect } from '../../prisma/connect.js';
import { PrismaClient } from '../../prisma/generated/gateway/index.js';
import { boundedServer } from '../../security-service/src/http.js';
import { trafficGuard } from '../../security-service/src/traffic.js';
import { environment } from './config/environment.js';
import { policyStore } from './services/policy.js';
import { healthService } from './services/health.js';
import { telemetryService } from './services/events.js';
import { scheduleAlerts } from './services/alerts.js';
import { cloudServices } from './services/cloud.js';
import { liveEvents } from './services/live.js';
import { createGateway } from './app.js';

const env = environment.parse(process.env);
const log = pino({ name: 'cloudshield-gateway' });
const db = connect(PrismaClient, env.DATABASE_URL);
const redis = createClient({
  url: env.REDIS_URL, disableOfflineQueue: true, commandsQueueMaxLength: 2000,
  socket: { connectTimeout: 2000 },
});
redis.on('error', () => log.warn('Redis connection failed'));
await Promise.all([db.$connect(), redis.connect()]);
const policies = await policyStore(db, log);
const guard = trafficGuard(redis);
const cloud = cloudServices(env, db, log);
const snapshot = healthService({ db, redis, env, policies, cloud });
let live;
const publish = (name, data) => live?.publish(name, data);
const telemetry = telemetryService(db, log, publish);
const { app, operators } = await createGateway({ env, db, guard, policies, cloud, snapshot, telemetry, log });
const server = boundedServer(createServer(app));
server.maxConnections = 500;
live = await liveEvents({ server, redis, env, auth: operators.auth, log });
const stopAlerts = scheduleAlerts({ db, policies, env, log, publish });
server.listen(8080, '0.0.0.0', () => log.info('CloudShield gateway ready'));

let stopping = false;
for (const signal of ['SIGTERM', 'SIGINT']) {
  process.once(signal, async () => {
    if (stopping) return;
    stopping = true;
    setTimeout(() => process.exit(1), 12000).unref();
    stopAlerts();
    policies.close();
    cloud.close();
    snapshot.close();
    try {
      await live.close();
      await telemetry.close();
      await db.$disconnect();
      redis.destroy();
      process.exit(0);
    } catch {
      log.error('Graceful shutdown failed');
      process.exit(1);
    }
  });
}
