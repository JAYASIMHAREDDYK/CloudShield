import { useEffect, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { ArrowDownRight, ChevronLeft, ChevronRight, CircleAlert, Database, Inbox, X } from 'lucide-react';
import { Chart as ChartJS, CategoryScale, LinearScale, PointElement, LineElement, ArcElement, Tooltip, Legend, Filler } from 'chart.js';
import { Doughnut, Line } from 'react-chartjs-2';
import { formatTime, nice, number } from './api';
import type { SecurityEvent, Summary } from './api';

ChartJS.register(CategoryScale, LinearScale, PointElement, LineElement, ArcElement, Tooltip, Legend, Filler);
export const accents = ['#36d5b0', '#7b92ff', '#f7bd69', '#fa7888', '#68b5e3', '#aa8af3'];

export function Panel({ title, detail, children, className = '' }: {
  title: string; detail?: ReactNode; children: ReactNode; className?: string;
}) {
  return <section className={'panel ' + className}><div className="panel-head"><h2>{title}</h2>{detail}</div>{children}</section>;
}

export function Stat({ title, value, icon, tone, detail }: {
  title: string; value: string | number; icon: ReactNode; tone: string; detail: string;
}) {
  return <div className="stat panel"><div className="stat-head"><span>{title}</span><i className={'stat-icon ' + tone}>{icon}</i></div>
    <strong>{typeof value === 'number' ? number(value) : value}</strong><small>{detail}</small></div>;
}

export function Chip({ value }: { value: string }) {
  const colors: Record<string, string> = {
    UP: 'mint', ALLOW: 'mint', NORMAL: 'mint', HIGH: 'amber', MEDIUM: 'amber', ALERT: 'amber',
    CRITICAL: 'rose', BLOCK: 'rose', DOWN: 'rose', RATE_LIMIT: 'violet', AUTOMATED: 'violet',
    SUSPICIOUS: 'amber', HIGH_RISK: 'rose', ONLINE: 'mint', ENABLED: 'mint', SENT: 'mint', FAILED: 'rose',
  };
  return <span className={'chip ' + (colors[value] ?? 'neutral')}>{nice(value)}</span>;
}

export function Empty({ children = 'No records match this view.' }: { children?: ReactNode }) {
  return <div className="empty"><Inbox size={23} /><span>{children}</span></div>;
}
export function ErrorText({ text }: { text?: string }) {
  return text ? <p role="alert" className="error"><CircleAlert size={16} />{text}</p> : null;
}

export function Table({ columns, rows }: { columns: string[]; rows: ReactNode[][] }) {
  if (!rows.length) return <Empty />;
  return <div className="table-wrap"><table><thead><tr>{columns.map(column => <th key={column}>{column}</th>)}</tr></thead>
    <tbody>{rows.map((row, index) => <tr key={index}>{row.map((cell, i) => <td key={i}>{cell}</td>)}</tr>)}</tbody></table></div>;
}

export function EventTable({ events, onSelect }: { events: SecurityEvent[]; onSelect: (event: SecurityEvent) => void }) {
  return <Table columns={['Time', 'Event', 'Endpoint', 'Risk', 'Decision', '']} rows={events.map(event => [
    <span className="muted nowrap">{formatTime(event.occurredAt)}</span>,
    <span className="event-name"><i className={'dot ' + event.severity.toLowerCase()} />{event.category}</span>,
    <code>{event.endpoint}</code>,
    <span className="risk-cell"><Chip value={event.severity} /><span className="muted">{event.score}</span></span>,
    <Chip value={event.action} />,
    <button className="icon-button" aria-label={'View event ' + event.id} onClick={() => onSelect(event)}><ArrowDownRight size={16} /></button>,
  ])} />;
}

export function EventDetail({ event, onClose }: { event: SecurityEvent; onClose: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const dialog = ref.current;
    dialog?.showModal();
    return () => dialog?.close();
  }, []);
  return <dialog ref={ref} className="event-dialog" onCancel={onClose} aria-labelledby="event-title">
    <div className="panel-head"><div><span className="muted">{formatTime(event.occurredAt)}</span><h2 id="event-title">{event.category}</h2></div>
      <button className="icon-button" aria-label="Close event" onClick={onClose}><X size={20} /></button></div>
    <div className="dialog-content"><div className="tag-row"><Chip value={event.severity} /><Chip value={event.action} /><Chip value={event.bot} /></div>
      <dl className="facts">{Object.entries({
        'Request ID': event.id, 'Source IP': event.ip, Endpoint: event.endpoint, Method: event.method, Status: event.status,
        'Latency': number(event.latencyMs) + ' ms', 'Inspection': number(event.inspectionMicros / 1000) + ' ms',
        'Matched rules': event.rules.join(', ') || 'None', 'Bot score': event.botScore,
      }).map(([key, value]) => <div key={key}><dt>{key}</dt><dd>{value}</dd></div>)}</dl>
      <h3>Risk score · {event.score}/100</h3><progress max={100} value={event.score} />
      <Table columns={['Indicator', 'Points']} rows={Object.entries(event.reasons).map(([reason, points]) => [reason, '+' + points])} />
    </div>
  </dialog>;
}

export function Pager({ page, size, total, change }: {
  page: number; size: number; total: number; change: (page: number) => void;
}) {
  return <div className="pagination"><span>{number(total)} records · Page {page} of {Math.max(1, Math.ceil(total / size))}</span>
    <button className="icon-button" type="button" aria-label="Previous page" onClick={() => change(page - 1)} disabled={page <= 1}><ChevronLeft size={17} /></button>
    <button className="icon-button" type="button" aria-label="Next page" onClick={() => change(page + 1)} disabled={page * size >= total}><ChevronRight size={17} /></button>
  </div>;
}

export function TrafficChart({ data }: { data: Summary }) {
  return <div className="chart-line"><Line
    aria-label="Requests and mitigations over time" role="img"
    data={{
      labels: data.timeline.map(item => new Date(item.time).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })),
      datasets: [
        { label: 'Requests', data: data.timeline.map(item => item.requests), borderColor: '#3ddbb8',
          backgroundColor: 'rgba(44, 199, 165, .14)', borderWidth: 2, pointRadius: 0, tension: .3, fill: 'origin' },
        { label: 'Mitigated', data: data.timeline.map(item => item.mitigated), borderColor: '#8899ff',
          backgroundColor: 'transparent', borderWidth: 1.5, pointRadius: 0, borderDash: [4, 4], tension: .25 },
      ],
    }}
    options={{
      responsive: true, maintainAspectRatio: false, animation: false, interaction: { intersect: false, mode: 'index' },
      plugins: { legend: { display: false } },
      scales: {
        x: { grid: { display: false }, ticks: { maxTicksLimit: 8, color: '#899aad', font: { size: 10 } } },
        y: { beginAtZero: true, ticks: { precision: 0, color: '#899aad', maxTicksLimit: 5 }, grid: { color: '#223141' },
          border: { display: false } },
      },
    }} /></div>;
}

export function CategoryChart({ categories }: { categories: Summary['categories'] }) {
  const total = categories.reduce((sum, item) => sum + item.count, 0);
  return <div className="distribution"><div className="threat-ring">
    <Doughnut role="img" aria-label="Threat categories" data={{
      labels: categories.length ? categories.map(item => item.category) : ['No incidents'],
      datasets: [{ data: categories.length ? categories.map(item => item.count) : [1],
        backgroundColor: categories.length ? accents : ['#243444'], borderWidth: 0, spacing: categories.length > 1 ? 4 : 0 }],
    }} options={{ cutout: '78%', responsive: true, maintainAspectRatio: false, animation: false,
      plugins: { legend: { display: false }, tooltip: { enabled: Boolean(categories.length) } } }} />
    <div className="threat-ring-label"><strong>{number(total)}</strong><small>Threat events</small></div>
  </div>
  <ul className="legend-list">{categories.length ? categories.slice(0, 6).map((item, i) => <li key={item.category}>
    <span><i style={{ background: accents[i % accents.length] }} />{item.category}</span><b>{item.count}</b></li>) :
    <li><span>No threat events in this range.</span></li>}</ul></div>;
}

export function useAction() {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');
  async function run(task: () => Promise<void>, success = '') {
    setPending(true); setError(''); setMessage('');
    try { await task(); setMessage(success); }
    catch (error) { setError((error as Error).message); }
    finally { setPending(false); }
  }
  return { pending, error, message, run };
}

export function Feedback({ error, message }: { error: string; message: string }) {
  return <><ErrorText text={error} />{message && <p className="feedback" role="status">{message}</p>}</>;
}

export function DatabaseStatus({ name, status }: { name: string; status: string }) {
  return <div className="status-line"><span><Database size={15} />{name}</span><Chip value={status} /></div>;
}
