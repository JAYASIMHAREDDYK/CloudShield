import { readFileSync } from 'node:fs';

const traffic = readFileSync(new URL('./traffic.lua', import.meta.url), 'utf8');
const failure = readFileSync(new URL('./failure.lua', import.meta.url), 'utf8');
const prefix = 'cloudshield:{traffic}:';
export const exemptTraffic = Object.freeze({ code: 0, waitMs: 0, frequency: 0, repeats: 0, failures: 0 });

export function trafficGuard(redis) {
  const blockKey = ip => prefix + ip + ':block';
  const failureKey = ip => prefix + ip + ':failures';
  return {
    async inspect(ip, endpoint, shape, login, p) {
      const client = prefix + ip + ':';
      const keys = [blockKey(ip), client + 'bucket', client + 'endpoint:' + endpoint, prefix + 'global:' + endpoint,
        client + 'frequency', client + 'shape:' + endpoint + ':' + shape, client + 'violations', failureKey(ip)];
      const args = [p.ipRate, p.ipBurst, p.endpointRate, p.endpointBurst, p.burstViolations,
        p.blockSeconds, +login, p.loginFailures, p.globalEndpointRate].map(String);
      const [code, waitMs, frequency, repeats, failures] = await redis.eval(traffic, { keys, arguments: args });
      return { code, waitMs, frequency, repeats, failures };
    },
    authFailure: ip => redis.eval(failure, { keys: [failureKey(ip)], arguments: [] }),
    block: (ip, seconds) => redis.set(blockKey(ip), 'MANUAL', { expiration: { type: 'EX', value: seconds } }),
    unblock: ip => redis.del(blockKey(ip)),
    ttl: ip => redis.pTTL(blockKey(ip)),
  };
}
