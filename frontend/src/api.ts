import { useCallback, useEffect, useState } from 'react';

export type Role = 'ADMIN' | 'ANALYST' | 'VIEWER';
export type Operator = { email: string; role: Role; enabled: boolean };
export type Session = { token: string; expiresIn: number; user: Operator };
export type SecurityEvent = {
  id: string; occurredAt: string; ip: string; endpoint: string; method: string; category: string;
  score: number; severity: string; rules: string[]; reasons: Record<string, number>; action: string;
  status: number; latencyMs: number; inspectionMicros: number; bot: string; botScore: number;
};
export type EventPage = { items: SecurityEvent[]; total: number; page: number; size: number };
export type Summary = {
  total: number; allowed: number; blocked: number; suspicious: number; rateLimited: number;
  activeIncidents: number; authFailures: number; averageMs: number; p50Ms: number; p95Ms: number; perSecond: number;
  timeline: { time: string; requests: number; mitigated: number }[];
  categories: { category: string; count: number }[];
  endpoints: { endpoint: string; count: number; averageMs: number }[];
  bots: { bot: string; count: number }[];
  source: string; from: string; to: string; interval: string;
};
export type Health = {
  status: string; gateway: string; store: string; postgres: string; redis: string; uptimeSeconds: number;
  rssBytes: number; heapUsedBytes: number; heapTotalBytes: number; cpuSeconds: number;
  eventLoopP95Ms: number; eventLoopUtilization: number; cloudWatch: string; s3: string;
};
export type Rule = { id: string; category: string; severity: string; enabled: boolean; literal: string | null };
export type Policy = {
  monitorOnly: boolean; requireProductKey: boolean; ipRate: number; ipBurst: number;
  endpointRate: number; endpointBurst: number; globalEndpointRate: number; burstViolations: number;
  blockSeconds: number; loginFailures: number; alertScore: number; blockScore: number; automatedBot: number;
  suspiciousBot: number; highBot: number; maxBodyBytes: number; retentionDays: number; notificationScore: number;
  repeatedAlerts: number; emailRecipient: string; ipAllowlist: string[]; botAllowlist: string[];
  wafAllowlist: string[]; rules: Rule[];
};
export type PolicySnapshot = { revision: number; policy: Policy };
export type BlockHistory = {
  id: string; ip: string; reason: string; source: string; startedAt: string; expiresAt: string; releasedAt: string | null;
};
export type Blocks = { active: { ip: string; reason: string; expiresAt: string; ttl: number }[]; history: BlockHistory[] };
export type Keys = { id: string; label: string; createdAt: string; revokedAt: string | null };
export type Notice = { id: string; occurredAt: string; eventId: string; severity: string; message: string; delivery: string; readAt: string | null };

export function http(token = '') {
  return async (path: string, init: RequestInit = {}) => {
    const headers = new Headers(init.headers);
    if (init.body) headers.set('Content-Type', 'application/json');
    if (token) headers.set('Authorization', 'Bearer ' + token);
    const response = await fetch(path, { ...init, headers, cache: 'no-store' });
    if (!response.ok) {
      const payload = await response.json().catch(() => null);
      throw new Error(payload?.error ?? 'Request failed (' + response.status + ')');
    }
    return response;
  };
}

export function useResource<T>(token: string, path: string | null, interval = 0, signal = 0) {
  const [data, setData] = useState<T>();
  const [error, setError] = useState('');
  const [reload, setReload] = useState(0);
  useEffect(() => {
    if (!path) return;
    const controller = new AbortController();
    let active = false;
    async function load() {
      if (!path || active) return;
      active = true;
      try {
        const res = await http(token)(path, { signal: controller.signal });
        const result: T = await res.json();
        if (!controller.signal.aborted) { setData(result); setError(''); }
      } catch (error) {
        if (!controller.signal.aborted) setError((error as Error).message);
      } finally { active = false; }
    }
    void load();
    const timer = interval ? window.setInterval(load, interval) : undefined;
    return () => { controller.abort(); window.clearInterval(timer); };
  }, [token, path, interval, reload, signal]);
  const refresh = useCallback(() => setReload(value => value + 1), []);
  return { data, error, refresh };
}

export const formatTime = (value: string) => new Date(value).toLocaleString([], {
  month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit',
});
export const nice = (value: string) => value.toLowerCase().replaceAll('_', ' ').replace(/^\w/, letter => letter.toUpperCase());
export const number = (value: number) => new Intl.NumberFormat(undefined, { maximumFractionDigits: 2 }).format(value);
export const body = (data: unknown): RequestInit => ({ body: JSON.stringify(data) });
