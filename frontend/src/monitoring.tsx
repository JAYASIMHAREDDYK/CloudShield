import { useState } from 'react';
import { Activity, ArrowUpRight, Check, Clock3, Gauge, Radio, Search, ShieldAlert, ShieldCheck, TriangleAlert } from 'lucide-react';
import { formatTime, nice, number, useResource } from './api';
import type { EventPage, Health, Notice, SecurityEvent, Summary } from './api';
import { CategoryChart, Chip, DatabaseStatus, Empty, ErrorText, EventDetail, EventTable, Pager, Panel, Stat, Table, TrafficChart } from './components';

export type PageProps = { token: string; live: boolean; tick: number; canEdit: boolean; isAdmin: boolean };

export function Overview({ token, tick, live, navigate }: PageProps & { navigate: (page: string) => void }) {
  const [period, setPeriod] = useState(60);
  const [selected, select] = useState<SecurityEvent>();
  const [from, setFrom] = useState<string>();
  const summary = useResource<Summary>(token, '/api/overview' + (from ? '?from=' + encodeURIComponent(from) : ''), 5000, tick);
  const events = useResource<EventPage>(token, '/api/events?size=35', 8000, tick);
  const health = useResource<Health>(token, '/api/health', 15000);
  const notices = useResource<Notice[]>(token, '/api/notifications', 12000, tick);
  const data = summary.data;
  const recent = (events.data?.items ?? []).filter(event => event.action !== 'ALLOW' && event.endpoint !== '/api/{operations}').slice(0, 5);
  return <>
    <ErrorText text={summary.error || events.error || health.error || notices.error} />
    <div className="section-meta"><span><i className={'dot ' + (live ? 'low' : 'medium')} />{live ? 'Live capture connected' : 'Polling captured data'}<span className="meta-divider" />Captured traffic</span>
      <select aria-label="Overview range" value={period} onChange={e => {
        const minutes = Number(e.target.value);
        setPeriod(minutes);
        setFrom(minutes === 60 ? undefined : new Date(Date.now() - minutes * 60000).toISOString());
      }}><option value={15}>Last 15 minutes</option><option value={60}>Last 60 minutes</option><option value={1440}>Last 24 hours</option></select>
    </div>
    <div className="stats">
      <Stat title="Total requests" value={data?.total ?? '—'} icon={<Activity size={18} />} tone="mint" detail="Captured store and sign-in traffic" />
      <Stat title="Allowed requests" value={data?.allowed ?? '—'} icon={<ShieldCheck size={18} />} tone="mint" detail="Permitted by gateway policy" />
      <Stat title="Blocked requests" value={data?.blocked ?? '—'} icon={<ShieldAlert size={18} />} tone="rose" detail={data ? number(data.rateLimited) + ' additional rate-limit responses' : 'Request denials'} />
      <Stat title="Suspicious requests" value={data?.suspicious ?? '—'} icon={<TriangleAlert size={18} />} tone="amber" detail="Alerted and forwarded" />
      <Stat title="Active incidents" value={data?.activeIncidents ?? '—'} icon={<Radio size={18} />} tone="violet" detail="Unacknowledged notifications" />
      <Stat title="Average latency" value={data ? number(data.averageMs) + ' ms' : '—'} icon={<Clock3 size={18} />} tone="blue"
        detail={data ? 'P95 ' + number(data.p95Ms) + ' ms' : 'Captured response time'} />
    </div>
    <div className="plots">
      <Panel title="Request throughput" detail={<span className="inline-legend"><i />Requests<i className="violet" />Mitigated</span>}>
        <div className="plot-caption"><strong>{data ? data.perSecond.toLocaleString(undefined, { maximumFractionDigits: 3 }) : '—'}</strong><span>avg requests / sec</span></div>
        {data ? <TrafficChart data={data} /> : <Empty>Waiting for captured traffic.</Empty>}
      </Panel>
      <Panel title="Threat distribution">{data ? <CategoryChart categories={data.categories} /> : <Empty />}</Panel>
    </div>
    <div className="plots lower">
      <Panel title="Recent security events" detail={<button className="link-button" onClick={() => navigate('threats')}>View events <ArrowUpRight size={14} /></button>}>
        <EventTable events={recent} onSelect={select} />
      </Panel>
      <Panel title="Application health" detail={health.data && <Chip value={health.data.status} />}>
        <div className="status-list">{health.data ? <>
          <DatabaseStatus name="Security gateway" status={health.data.gateway} /><DatabaseStatus name="Protected store" status={health.data.store} />
          <DatabaseStatus name="PostgreSQL" status={health.data.postgres} /><DatabaseStatus name="Redis" status={health.data.redis} />
        </> : <Empty>Checking service health.</Empty>}</div>
      </Panel>
    </div>
    {selected && <EventDetail event={selected} onClose={() => select(undefined)} />}
  </>;
}

export function Events({ token, tick, live }: PageProps) {
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState('');
  const [query, setQuery] = useState('');
  const [severity, setSeverity] = useState('');
  const [action, setAction] = useState('');
  const [selected, select] = useState<SecurityEvent>();
  const params = new URLSearchParams({ page: String(page) });
  if (query) params.set('q', query);
  if (severity) params.set('severity', severity);
  if (action) params.set('action', action);
  const { data, error } = useResource<EventPage>(token, '/api/events?' + params, 8000, tick);
  return <Panel title="Event stream" detail={<span className="muted inline-flex items-center gap-2"><i className={'dot ' + (live ? 'low' : 'medium')} />{live ? 'Live' : 'Polling'}</span>}>
    <form className="filters" onSubmit={e => { e.preventDefault(); setQuery(search.trim()); setPage(1); }}>
      <label className="search-field"><Search size={16} /><input aria-label="Search events" value={search} onChange={e => setSearch(e.target.value)} placeholder="Search endpoint, source IP or category" maxLength={100} /></label>
      <button className="button" type="submit">Search</button>
      <select aria-label="Risk severity" value={severity} onChange={e => { setSeverity(e.target.value); setPage(1); }}>
        <option value="">All severities</option>{['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].map(value => <option key={value} value={value}>{nice(value)}</option>)}</select>
      <select aria-label="Event decision" value={action} onChange={e => { setAction(e.target.value); setPage(1); }}>
        <option value="">All decisions</option>{['ALLOW', 'ALERT', 'BLOCK', 'RATE_LIMIT'].map(value => <option key={value} value={value}>{nice(value)}</option>)}</select>
    </form>
    <ErrorText text={error} /><EventTable events={data?.items ?? []} onSelect={select} />
    {data && <Pager {...data} change={setPage} />}
    {selected && <EventDetail event={selected} onClose={() => select(undefined)} />}
  </Panel>;
}

export function Cloud({ token }: PageProps) {
  const { data, error } = useResource<Health>(token, '/api/health', 5000);
  const mb = (bytes: number) => number(bytes / 1048576) + ' MiB';
  return <><ErrorText text={error} />
    {data && <><div className="stats compact">
      <Stat title="Gateway uptime" value={number(data.uptimeSeconds) + ' s'} detail="Current process lifetime" tone="mint" icon={<Clock3 size={18} />} />
      <Stat title="Resident memory" value={mb(data.rssBytes)} detail={'V8 heap used ' + mb(data.heapUsedBytes)} tone="violet" icon={<Activity size={18} />} />
      <Stat title="CPU time" value={number(data.cpuSeconds) + ' s'} detail="Cumulative process CPU time" tone="blue" icon={<Gauge size={18} />} />
      <Stat title="Event loop delay" value={number(data.eventLoopP95Ms) + ' ms'} detail={'Utilization ' + number(data.eventLoopUtilization * 100) + '%'} tone="amber" icon={<Radio size={18} />} />
    </div>
    <div className="split"><Panel title="Service connectivity"><div className="status-list">
      <DatabaseStatus name="Gateway" status={data.gateway} /><DatabaseStatus name="Protected store" status={data.store} />
      <DatabaseStatus name="PostgreSQL" status={data.postgres} /><DatabaseStatus name="Redis" status={data.redis} />
    </div></Panel><Panel title="AWS integrations"><div className="body-pad">
      <dl className="facts"><div><dt>CloudWatch metrics</dt><dd>{data.cloudWatch}</dd></div>
        <div><dt>S3 report storage</dt><dd>{data.s3}</dd></div></dl>
    </div></Panel></div></>}
  </>;
}

export function Notices({ notices, canEdit, ack, open }: {
  notices: Notice[]; canEdit: boolean; ack: (id: string) => void; open: (id: string) => void;
}) {
  return <Table columns={['Time', 'Alert', 'Severity', 'Email', '']} rows={notices.map(notice => [
    formatTime(notice.occurredAt), <button className="link-button" onClick={() => open(notice.eventId)}>{notice.message}</button>,
    <Chip value={notice.severity} />, nice(notice.delivery),
    notice.readAt ? <span className="muted"><Check size={15} aria-label="Acknowledged" /></span> : canEdit ?
      <button className="button small" onClick={() => ack(notice.id)}>Acknowledge</button> : 'Unread',
  ])} />;
}
