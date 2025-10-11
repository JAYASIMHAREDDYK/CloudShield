import { useState } from 'react';
import { Download, KeyRound, Plus, Search, UserRound } from 'lucide-react';
import { body, formatTime, http, nice, number, useResource } from './api';
import type { Blocks, EventPage, Health, Keys, Operator, Role, Summary } from './api';
import { Chip, Empty, ErrorText, EventDetail, EventTable, Feedback, Panel, Table, useAction } from './components';
import type { PageProps } from './monitoring';
import { Allowlist, NumberFields, SavePolicy, usePolicy } from './policy-pages';

export function ApiPage({ token, tick, isAdmin }: PageProps) {
  const [label, setLabel] = useState('');
  const [secret, setSecret] = useState('');
  const endpoints = useResource<{ path: string; method: string; access: string }[]>(token, '/api/endpoints', 10000);
  const keys = useResource<Keys[]>(token, isAdmin ? '/api/admin/keys' : null);
  const stats = useResource<Summary>(token, '/api/overview', 8000, tick);
  const failures = useResource<EventPage>(token, '/api/events?status=401&size=10', 8000, tick);
  const [selected, select] = useState<EventPage['items'][number]>();
  const action = useAction();
  return <><ErrorText text={endpoints.error || keys.error || stats.error || failures.error} />
    <Panel title="Protected endpoints"><Table columns={['Method', 'Path', 'Authorization', 'Requests (1h)', 'Average latency']} rows={
      (endpoints.data ?? []).map(item => {
        const metric = stats.data?.endpoints.find(row => row.endpoint === item.path);
        return [item.method, <code>{item.path}</code>, nice(item.access), metric?.count ?? 0,
          metric ? number(metric.averageMs) + ' ms' : '—'];
      })} /></Panel>
    {isAdmin && <Panel title="Catalogue API keys" className="spaced">
      <form className="inline-form body-pad" onSubmit={e => { e.preventDefault(); void action.run(async () => {
        const response = await http(token)('/api/admin/keys', { method: 'POST', ...body({ label }) });
        setSecret((await response.json()).key); setLabel(''); keys.refresh();
      }, 'API key created.'); }}>
        <label>Key label<input required maxLength={80} value={label} onChange={e => setLabel(e.target.value)} /></label>
        <button className="button primary" disabled={action.pending}><KeyRound size={16} />Create key</button>
      </form>
      <Feedback {...action} />
      {secret && <div className="secret body-pad"><label>Copy this key now. It is displayed once.<input readOnly value={secret} onFocus={event => event.target.select()} /></label>
        <button className="button small" onClick={() => setSecret('')}>Hide key</button></div>}
      <Table columns={['Label', 'Created', 'Status', '']} rows={(keys.data ?? []).map(key => [
        key.label, formatTime(key.createdAt), <Chip value={key.revokedAt ? 'REVOKED' : 'ENABLED'} />,
        !key.revokedAt && <button className="button small danger" disabled={action.pending} onClick={() => void action.run(async () => {
          await http(token)('/api/admin/keys/' + key.id, { method: 'DELETE' }); keys.refresh();
        }, 'API key revoked.')}>Revoke</button>,
      ])} />
    </Panel>}
    <Panel title="Recent authentication failures" className="spaced"><EventTable events={failures.data?.items ?? []} onSelect={select} /></Panel>
    {selected && <EventDetail event={selected} onClose={() => select(undefined)} />}
  </>;
}

export function BotsPage({ token, tick, canEdit }: PageProps) {
  const editor = usePolicy(token);
  const [classification, setClassification] = useState('SUSPICIOUS');
  const [selected, select] = useState<EventPage['items'][number]>();
  const types = ['NORMAL', 'AUTOMATED', 'SUSPICIOUS', 'HIGH_RISK'];
  const overview = useResource<Summary>(token, '/api/overview', 8000, tick);
  const events = useResource<EventPage>(token, '/api/events?size=15&bot=' + classification, 8000, tick);
  return <>
    <ErrorText text={events.error || overview.error} />
    <Panel title="Bot classifications · Last hour"><Table columns={['Classification', 'Captured store requests']} rows={types.map(type => [
      <Chip value={type} />, overview.data?.bots.find(item => item.bot === type)?.count ?? 0,
    ])} /></Panel>
    <Panel title="Bot scoring and exceptions" className="spaced"><div className="body-pad">
      <NumberFields editor={editor} canEdit={canEdit} fields={[
        ['automatedBot', 'Automated threshold'], ['suspiciousBot', 'Suspicious threshold'], ['highBot', 'High-risk threshold'],
      ]} />
      <Allowlist editor={editor} field="botAllowlist" label="Bot allowlist (comma-separated IPs)" canEdit={canEdit} />
    </div><SavePolicy editor={editor} canEdit={canEdit} /></Panel>
    <Panel title="Bot activity" className="spaced" detail={<select aria-label="Bot classification" value={classification} onChange={e => setClassification(e.target.value)}>
      {types.map(type => <option key={type} value={type}>{nice(type)}</option>)}</select>}>
      <EventTable events={events.data?.items ?? []} onSelect={select} />
    </Panel>
    {selected && <EventDetail event={selected} onClose={() => select(undefined)} />}
  </>;
}

export function IpPage({ token, tick, canEdit }: PageProps) {
  const editor = usePolicy(token);
  const blocks = useResource<Blocks>(token, '/api/blocks', 5000, tick);
  const action = useAction();
  const [ip, setIp] = useState('');
  const [reason, setReason] = useState('');
  const [seconds, setSeconds] = useState(60);
  return <>
    <ErrorText text={blocks.error} />
    <Panel title="Active IP blocks">
      {canEdit && <form className="body-pad inline-form" onSubmit={e => {
        e.preventDefault();
        void action.run(async () => {
          await http(token)('/api/security/blocks', { method: 'POST', ...body({ ip, reason, seconds }) });
          setIp(''); setReason(''); blocks.refresh();
        }, 'Address blocked.');
      }}>
        <label>IP address<input required maxLength={45} value={ip} onChange={e => setIp(e.target.value)} /></label>
        <label>Reason<input required minLength={3} maxLength={200} value={reason} onChange={e => setReason(e.target.value)} /></label>
        <label>Duration (seconds)<input required type="number" min={5} max={86400} value={seconds} onChange={e => setSeconds(Number(e.target.value))} /></label>
        <button className="button danger" disabled={action.pending}>Block address</button>
      </form>}
      <Feedback {...action} />
      <Table columns={['Address', 'Reason', 'Expires', '']} rows={(blocks.data?.active ?? []).map(item => [
        <code>{item.ip}</code>, item.reason, formatTime(item.expiresAt),
        canEdit && <button className="button small" disabled={action.pending} onClick={() => void action.run(async () => {
          await http(token)('/api/security/blocks/' + encodeURIComponent(item.ip), { method: 'DELETE' }); blocks.refresh();
        }, 'Address unblocked.')}>Unblock</button>,
      ])} />
    </Panel>
    <Panel title="IP allowlist" className="spaced"><div className="body-pad"><Allowlist editor={editor} field="ipAllowlist"
      label="Trusted source IPs (comma-separated)" canEdit={canEdit} /></div><SavePolicy editor={editor} canEdit={canEdit} /></Panel>
    <Panel title="Block history" className="spaced"><Table columns={['Address', 'Reason', 'Source', 'Started', 'Expiration', 'Released']} rows={
      (blocks.data?.history ?? []).map(item => [<code>{item.ip}</code>, item.reason, nice(item.source), formatTime(item.startedAt),
        formatTime(item.expiresAt), item.releasedAt ? formatTime(item.releasedAt) : '—'])} /></Panel>
  </>;
}

export function ReportsPage({ token, canEdit }: PageProps) {
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [query, setQuery] = useState('');
  const report = useResource<Summary>(token, '/api/reports' + query);
  const health = useResource<Health>(token, canEdit ? '/api/health' : null);
  const action = useAction();
  const [rangeError, setRangeError] = useState('');
  async function download(format: string) {
    await action.run(async () => {
      const response = await http(token)('/api/reports/download/' + format + query);
      const href = URL.createObjectURL(await response.blob());
      const link = document.createElement('a');
      link.href = href; link.download = 'cloudshield-summary.' + format; link.click();
      window.setTimeout(() => URL.revokeObjectURL(href), 1000);
    }, 'Report downloaded.');
  }
  return <Panel title="Security summary" detail={<span className="muted">Captured traffic</span>}>
    <form className="inline-form body-pad" onSubmit={e => {
      e.preventDefault();
      if (from && to && new Date(to) <= new Date(from)) { setRangeError('End time must be after the start time.'); return; }
      const params = new URLSearchParams();
      if (from) params.set('from', new Date(from).toISOString());
      if (to) params.set('to', new Date(to).toISOString());
      setQuery(params.size ? '?' + params : ''); setRangeError(''); report.refresh();
    }}>
      <label>From (local time)<input type="datetime-local" value={from} onChange={e => setFrom(e.target.value)} /></label>
      <label>To (local time)<input type="datetime-local" value={to} onChange={e => setTo(e.target.value)} /></label>
      <button className="button primary">Apply range</button>
    </form>
    <ErrorText text={rangeError || report.error} /><Feedback {...action} />
    {!report.data ? <Empty>Loading report.</Empty> : <>
      <div className="body-pad"><p className="muted">{formatTime(report.data.from)} to {formatTime(report.data.to)}</p></div>
      <Table columns={['Metric', 'Value']} rows={[
        ['Requests', report.data.total], ['Allowed', report.data.allowed], ['Blocked', report.data.blocked],
        ['Rate limited', report.data.rateLimited], ['Suspicious', report.data.suspicious],
        ['Authentication failures', report.data.authFailures], ['P50 latency', number(report.data.p50Ms) + ' ms'],
        ['P95 latency', number(report.data.p95Ms) + ' ms'],
      ]} />
      <div className="form-actions">
        {['csv', 'pdf'].map(format => <button key={format} className="button" disabled={action.pending}
          onClick={() => void download(format)}><Download size={16} />{format.toUpperCase()}</button>)}
        {health.data?.s3 === 'Configured' && <button className="button primary" disabled={action.pending} onClick={() =>
          void action.run(async () => { await http(token)('/api/reports/archive/pdf' + query, { method: 'POST' }); }, 'PDF archived in S3.')}>Archive PDF in S3</button>}
      </div>
    </>}
  </Panel>;
}

type Audit = { id: string; occurredAt: string; actor: string; operation: string; resource: string };
const roles: Role[] = ['ADMIN', 'ANALYST', 'VIEWER'];
export function AdminPage({ token, isAdmin, canEdit }: PageProps) {
  const editor = usePolicy(token);
  const users = useResource<Operator[]>(token, isAdmin ? '/api/admin/users' : null);
  const audit = useResource<Audit[]>(token, isAdmin ? '/api/admin/audit' : null, 10000);
  const [draft, setDraft] = useState({ email: '', role: 'VIEWER' as Role, enabled: true, password: '' });
  const [existing, setExisting] = useState(false);
  const action = useAction();
  const p = editor.current?.policy;
  return <>
    {isAdmin && <><Panel title="Operators">
      <form className="body-pad inline-form" onSubmit={e => { e.preventDefault(); void action.run(async () => {
        const { email, role, enabled, password } = draft;
        await http(token)(existing ? '/api/admin/users/' + encodeURIComponent(email) : '/api/admin/users', {
          method: existing ? 'PUT' : 'POST',
          ...body(existing ? { role, enabled, ...(password ? { password } : {}) } : { email, role, password }),
        });
        setDraft({ email: '', role: 'VIEWER', enabled: true, password: '' }); setExisting(false); users.refresh(); audit.refresh();
      }, 'Operator saved.'); }}>
        <label>Email<input type="email" required value={draft.email} disabled={existing} onChange={e => setDraft({ ...draft, email: e.target.value })} /></label>
        <label>{existing ? 'New password (optional)' : 'Password'}<input type="password" autoComplete="new-password" minLength={12}
          maxLength={128} required={!existing} value={draft.password} onChange={e => setDraft({ ...draft, password: e.target.value })} /></label>
        <label>Role<select value={draft.role} onChange={e => setDraft({ ...draft, role: e.target.value as Role })}>
          {roles.map(role => <option key={role} value={role}>{nice(role)}</option>)}</select></label>
        {existing && <label className="check-label"><input type="checkbox" checked={draft.enabled} onChange={e => setDraft({ ...draft, enabled: e.target.checked })} />Enabled</label>}
        <button className="button primary" disabled={action.pending}><Plus size={16} />{existing ? 'Save operator' : 'Create operator'}</button>
        {existing && <button className="button" type="button" onClick={() => {
          setExisting(false); setDraft({ email: '', role: 'VIEWER', enabled: true, password: '' });
        }}>Cancel</button>}
      </form>
      <ErrorText text={users.error} /><Feedback {...action} />
      <Table columns={['Email', 'Role', 'Status', '']} rows={(users.data ?? []).map(user => [
        user.email, nice(user.role), <Chip value={user.enabled ? 'ENABLED' : 'DISABLED'} />,
        <button className="button small" onClick={() => { setExisting(true); setDraft({ ...user, password: '' }); }}>Edit operator</button>,
      ])} />
    </Panel>
    <Panel title="Audit history" className="spaced"><ErrorText text={audit.error} />
      <Table columns={['Time', 'Operator', 'Operation', 'Resource']} rows={(audit.data ?? []).map(entry =>
        [formatTime(entry.occurredAt), entry.actor, nice(entry.operation), entry.resource])} /></Panel></>}
    <Panel title="Notification and security settings" className={isAdmin ? 'spaced' : ''}><div className="body-pad">
      <NumberFields editor={editor} canEdit={canEdit} fields={[
        ['notificationScore', 'Notification risk threshold'], ['repeatedAlerts', 'Repeated activity threshold'],
        ['alertScore', 'Risk alert threshold'], ['blockScore', 'WAF blocking threshold'],
        ['retentionDays', 'Event retention (days)'], ['maxBodyBytes', 'Protected body maximum (bytes)'],
      ]} />
      {p && <div className="form-grid policy-end">
        <label>Alert recipient<input type="email" disabled={!canEdit} value={p.emailRecipient} placeholder="In-app alerts only"
          onChange={e => editor.edit({ emailRecipient: e.target.value })} /></label>
        <label className="check-label"><input type="checkbox" disabled={!canEdit} checked={p.requireProductKey}
          onChange={e => editor.edit({ requireProductKey: e.target.checked })} />Require API key for catalogue requests</label>
      </div>}
    </div><SavePolicy editor={editor} canEdit={canEdit} /></Panel>
  </>;
}

type Product = { id: number; name: string; description: string; price: string };
export function StorePage() {
  const [search, setSearch] = useState('');
  const [query, setQuery] = useState('');
  const [key, setKey] = useState('');
  const [customer, setCustomer] = useState('');
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [profile, setProfile] = useState<{ displayName: string; email: string }>();
  const [products, setProducts] = useState<Product[]>();
  const catalogue = useResource<Product[]>('', key ? null : '/app-api/products?search=' + encodeURIComponent(query));
  const action = useAction();
  const list = key ? products : catalogue.data;
  return <div className="split store-grid">
    <Panel title="Product catalogue" detail={<span className="muted">Demo inventory</span>}>
      <form className="body-pad inline-form" onSubmit={e => {
        e.preventDefault();
        setQuery(search);
        if (!key) { catalogue.refresh(); return; }
        void action.run(async () => {
          const response = await http()('/app-api/products?search=' + encodeURIComponent(search), { headers: { 'X-API-Key': key } });
          setProducts(await response.json());
        });
      }}><label>Product search<input value={search} maxLength={100} onChange={e => setSearch(e.target.value)} /></label>
        <label>Catalogue API key (optional)<input type="password" value={key} onChange={e => setKey(e.target.value)} /></label>
        <button className="button primary"><Search size={16} />Search</button></form>
      <ErrorText text={key ? '' : catalogue.error} />
      <Table columns={['Product', 'Description', 'Price']} rows={(list ?? []).map(product =>
        [product.name, product.description, '$' + Number(product.price).toFixed(2)])} />
    </Panel>
    <Panel title="Store account" detail={<UserRound size={18} />}>
      {profile ? <div className="body-pad"><p>{profile.displayName}</p><p className="muted">{profile.email}</p>
        <button className="button" onClick={() => { setProfile(undefined); setCustomer(''); }}>Store sign out</button></div> :
        <form className="body-pad form-stack" key={mode} onSubmit={e => {
          e.preventDefault();
          const form = new FormData(e.currentTarget);
          void action.run(async () => {
            const response = await http()('/app-api/' + mode, { method: 'POST', ...body(Object.fromEntries(form)) });
            if (mode === 'register') { setMode('login'); return; }
            const { token } = await response.json();
            setCustomer(token);
            setProfile(await (await http(token)('/app-api/profile')).json());
          }, mode === 'register' ? 'Account created. Sign in to view the profile.' : 'Profile loaded.');
        }}>
          {mode === 'register' && <label>Display name<input name="displayName" required maxLength={80} /></label>}
          <label>Email<input type="email" name="email" autoComplete="email" required /></label>
          <label>Password<input type="password" name="password" minLength={12} maxLength={128}
            autoComplete={mode === 'register' ? 'new-password' : 'current-password'} required /></label>
          <button className="button primary" disabled={action.pending}>{mode === 'login' ? 'Store sign in' : 'Create account'}</button>
          <button type="button" className="link-button" onClick={() => setMode(mode === 'login' ? 'register' : 'login')}>
            {mode === 'login' ? 'Register a demo account' : 'Return to store sign in'}</button>
        </form>}
      {profile && customer && <button className="link-button body-pad" onClick={() => void action.run(async () => {
        setProfile(await (await http(customer)('/app-api/profile')).json());
      }, 'Profile refreshed.')}>Refresh profile</button>}
      <Feedback {...action} />
    </Panel>
  </div>;
}
