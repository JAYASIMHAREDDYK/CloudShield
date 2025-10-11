import { StrictMode, useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { io } from 'socket.io-client';
import {
  Activity, Bell, Boxes, ChevronRight, Cloud as CloudIcon, FileBarChart, Fingerprint, KeyRound,
  LayoutDashboard, LogOut, Menu, Network, Radar, Settings, Shield, ShieldCheck, X,
} from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import { body, http, nice, useResource } from './api';
import type { Notice, SecurityEvent, Session } from './api';
import { ErrorText, EventDetail, Panel, useAction } from './components';
import { Cloud, Events, Notices, Overview } from './monitoring';
import { TrafficPage, WafPage } from './policy-pages';
import { AdminPage, ApiPage, BotsPage, IpPage, ReportsPage, StorePage } from './operations';
import './styles.css';

type Nav = { id: string; label: string; title: string; description: string; icon: LucideIcon };
const groups: { name: string; links: Nav[] }[] = [
  { name: 'Operations', links: [
    { id: 'overview', label: 'Overview', title: 'Security overview', icon: LayoutDashboard, description: 'Traffic, threat activity, and service health across your gateway.' },
    { id: 'threats', label: 'Threat monitoring', title: 'Threat monitoring', icon: Radar, description: 'Investigate captured requests and the reasons behind each decision.' },
    { id: 'notifications', label: 'Notifications', title: 'Notifications', icon: Bell, description: 'Review critical incidents and repeated security activity.' },
  ] },
  { name: 'Protection', links: [
    { id: 'waf', label: 'WAF management', title: 'Web application firewall', icon: ShieldCheck, description: 'Manage signature rules and inspection policy.' },
    { id: 'api', label: 'API security', title: 'API security', icon: KeyRound, description: 'Inspect protected endpoints, credentials, and authentication failures.' },
    { id: 'traffic', label: 'Traffic protection', title: 'Traffic protection', icon: Activity, description: 'Observe application-layer request bursts and Redis token buckets.' },
    { id: 'bots', label: 'Bot management', title: 'Bot management', icon: Fingerprint, description: 'Review behavioral classifications and tuned thresholds.' },
    { id: 'ip', label: 'IP management', title: 'IP management', icon: Network, description: 'Review blocks, expiration, and trusted IP addresses.' },
  ] },
  { name: 'Platform', links: [
    { id: 'cloud', label: 'Cloud monitoring', title: 'Cloud monitoring', icon: CloudIcon, description: 'Monitor infrastructure connectivity and gateway process metrics.' },
    { id: 'reports', label: 'Reports', title: 'Security reports', icon: FileBarChart, description: 'Filter captured activity and export summaries for review.' },
    { id: 'admin', label: 'Administration', title: 'Administration', icon: Settings, description: 'Manage operators, audit activity, and gateway settings.' },
    { id: 'store', label: 'Protected store', title: 'Protected demo store', icon: Boxes, description: 'Browse and sign in through the same gateway used to capture your traffic.' },
  ] },
];
const pages = groups.flatMap(group => group.links);
const resolve = () => pages.find(page => page.id === location.hash.slice(1))?.id ?? 'overview';

function Brand() {
  return <div className="brand"><span className="brand-icon"><Shield size={23} strokeWidth={2.1} /><i /></span>
    <span><strong>CloudShield</strong><small>Security operations</small></span></div>;
}

function Login({ onLogin }: { onLogin: (value: Session) => void }) {
  const action = useAction();
  return <main className="login-screen">
    <div className="login-shell">
      <div className="login-intro"><Brand /><ShieldCheck size={72} strokeWidth={1.1} className="login-shield" />
        <h1>Cloud application<br />security gateway</h1>
        <p>Inspect traffic, investigate security events, and manage protection policy in one console.</p>
      </div>
      <section className="login-form"><h2>Operator sign in</h2><p className="muted">Use your CloudShield operator account.</p>
        <form className="form-stack" onSubmit={event => {
          event.preventDefault();
          const form = new FormData(event.currentTarget);
          void action.run(async () => {
            const response = await http()('/api/auth/login', { method: 'POST', ...body(Object.fromEntries(form)) });
            onLogin(await response.json());
          });
        }}>
          <label>Email<input type="email" name="email" autoComplete="username" placeholder="operator@example.com" required /></label>
          <label>Password<input name="password" type="password" autoComplete="current-password" required minLength={12} maxLength={128} /></label>
          <ErrorText text={action.error} />
          <button className="button primary" disabled={action.pending}>{action.pending ? 'Signing in…' : 'Sign in'}<ChevronRight size={16} /></button>
        </form>
      </section>
    </div>
  </main>;
}

function Dashboard({ session, logout }: { session: Session; logout: () => void }) {
  const [route, setRoute] = useState(resolve);
  const [isOpen, setOpen] = useState(false);
  const [live, setLive] = useState(false);
  const [tick, bump] = useState(0);
  const [event, setEvent] = useState<SecurityEvent>();
  const action = useAction();
  const me = useResource<Session['user']>(session.token, '/api/me', 15000);
  const user = me.data ?? session.user;
  const notifications = useResource<Notice[]>(session.token, '/api/notifications', 10000, tick);
  const active = notifications.data?.filter(notice => !notice.readAt).length ?? 0;
  useEffect(() => {
    const onHash = () => setRoute(resolve());
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);
  useEffect(() => {
    const socket = io({ transports: ['websocket'], auth: { token: session.token } });
    let pending = 0;
    const onEvent = () => {
      if (!pending) pending = window.setTimeout(() => { bump(value => value + 1); pending = 0; }, 1000);
    };
    socket.on('connect', () => setLive(true));
    socket.on('disconnect', () => setLive(false));
    socket.on('connect_error', () => setLive(false));
    socket.on('security:event', onEvent);
    socket.on('security:notification', onEvent);
    return () => { window.clearTimeout(pending); socket.disconnect(); };
  }, [session.token]);
  const nav = (page: string) => { location.hash = page; setRoute(page); setOpen(false); window.scrollTo(0, 0); };
  const page = pages.find(page => page.id === route) ?? pages[0];
  const props = { token: session.token, tick, live, canEdit: user.role !== 'VIEWER', isAdmin: user.role === 'ADMIN' };
  const contents = {
    overview: <Overview {...props} navigate={nav} />, threats: <Events {...props} />,
    waf: <WafPage {...props} />, api: <ApiPage {...props} />, traffic: <TrafficPage {...props} />,
    bots: <BotsPage {...props} />, ip: <IpPage {...props} />, cloud: <Cloud {...props} />,
    reports: <ReportsPage {...props} />, admin: <AdminPage {...props} />, store: <StorePage />,
    notifications: <Panel title="Incident notifications"><ErrorText text={action.error || notifications.error} />
      <Notices notices={notifications.data ?? []} canEdit={props.canEdit} ack={id => void action.run(async () => {
        await http(session.token)('/api/security/notifications/' + id + '/read', { method: 'PUT' }); notifications.refresh();
      })} open={id => void action.run(async () => {
        setEvent(await (await http(session.token)('/api/events/' + id)).json());
      })} /></Panel>,
  };
  return <div className="shell">
    <a className="skip" href="#main-content">Skip to content</a>
    {isOpen && <button className="overlay" aria-label="Close navigation" onClick={() => setOpen(false)} />}
    <aside className={'sidebar ' + (isOpen ? 'open' : '')}>
      <div className="sidebar-brand"><Brand /><button className="icon-button mobile-only" aria-label="Close navigation" onClick={() => setOpen(false)}><X size={20} /></button></div>
      <nav aria-label="Dashboard navigation">{groups.map(group => <div className="nav-group" key={group.name}>
        <div className="nav-label">{group.name}</div>
        {group.links.map(link => <a key={link.id} href={'#' + link.id} aria-current={route === link.id ? 'page' : undefined}
          className={'nav-link ' + (route === link.id ? 'active' : '')} onClick={e => { e.preventDefault(); nav(link.id); }}>
          <link.icon size={17} strokeWidth={1.8} /><span>{link.label}</span>
          {link.id === 'notifications' && active > 0 && <small className="nav-count">{active}</small>}
        </a>)}
      </div>)}</nav>
      <div className="sidebar-foot"><div className="avatar">{user.email.slice(0, 2).toUpperCase()}</div>
        <div className="operator"><strong>{user.email.split('@')[0]}</strong><span>{nice(user.role)}</span></div>
        <button className="icon-button" aria-label="Sign out" onClick={logout}><LogOut size={17} /></button>
      </div>
    </aside>
    <div className="viewport">
      <header className="topbar">
        <div className="breadcrumb"><button className="icon-button mobile-only" aria-label="Open navigation" onClick={() => setOpen(true)}><Menu size={20} /></button>
          <span>Console</span><ChevronRight size={14} /><strong>{page.label}</strong></div>
        <div className="top-actions"><span className="connection"><i className={'dot ' + (live ? 'low' : 'medium')} />{live ? 'Live' : 'Polling'}</span>
          <button className="icon-button bell" aria-label="Open notifications" onClick={() => nav('notifications')}><Bell size={18} />{active > 0 && <i />}</button></div>
      </header>
      <main id="main-content">
        <div className="page-heading"><div><h1>{page.title}</h1><p>{page.description}</p></div></div>
        {contents[route as keyof typeof contents]}
      </main>
    </div>
    {event && <EventDetail event={event} onClose={() => setEvent(undefined)} />}
  </div>;
}

function App() {
  const [session, setSession] = useState<Session>();
  useEffect(() => {
    if (!session) return;
    const expiry = window.setTimeout(() => setSession(undefined), session.expiresIn * 1000);
    return () => window.clearTimeout(expiry);
  }, [session]);
  return session ? <Dashboard session={session} logout={() => setSession(undefined)} /> : <Login onLogin={setSession} />;
}

createRoot(document.getElementById('root')!).render(<StrictMode><App /></StrictMode>);
