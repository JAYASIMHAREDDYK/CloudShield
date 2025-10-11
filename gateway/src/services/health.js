import { monitorEventLoopDelay, performance } from 'node:perf_hooks';
import { endpoints } from '../../../security-service/src/policy.js';

export function healthService({ db, redis, env, policies, cloud }) {
  const loop = monitorEventLoopDelay({ resolution: 20 });
  loop.enable();
  async function snapshot() {
    const [postgres, cache, store] = await Promise.allSettled([
      db.$queryRaw`SELECT 1`,
      redis.withCommandOptions({ timeout: 2000, rejectInFlight: true }).ping(),
      fetch(new URL('/health', env.STORE_URL), { signal: AbortSignal.timeout(2000) }).then(async response => {
        await response.body?.cancel();
        if (!response.ok) throw new Error('Store is unavailable');
      }),
    ]);
    const check = item => item.status === 'fulfilled' ? 'UP' : 'DOWN';
    const status = [postgres, cache, store].every(item => item.status === 'fulfilled') ? 'UP' : 'DEGRADED';
    const memory = process.memoryUsage();
    return {
      status, gateway: 'UP', postgres: check(postgres), redis: check(cache), store: check(store),
      uptimeSeconds: Math.floor(process.uptime()),
      rssBytes: memory.rss, heapUsedBytes: memory.heapUsed, heapTotalBytes: memory.heapTotal,
      cpuSeconds: (process.cpuUsage().user + process.cpuUsage().system) / 1e6,
      eventLoopP95Ms: loop.percentile(95) / 1e6,
      eventLoopUtilization: performance.eventLoopUtilization().utilization,
      ...cloud.status(),
    };
  }
  snapshot.close = () => loop.disable();
  snapshot.policy = () => policies.get();
  snapshot.endpoints = () => Object.entries(endpoints).map(([path, endpoint]) => ({
    path, ...endpoint, access: endpoint.access === 'PUBLIC_OR_API_KEY' && policies.get().policy.requireProductKey
      ? 'API_KEY_REQUIRED' : endpoint.access,
  }));
  return snapshot;
}
