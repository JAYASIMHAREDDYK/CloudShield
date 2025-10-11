import { useState } from 'react';
import { FlaskConical, Plus, Save } from 'lucide-react';
import { body, http, nice, useResource } from './api';
import type { Policy, PolicySnapshot, Rule, Blocks, Summary } from './api';
import { Chip, Empty, ErrorText, Feedback, Panel, Table, TrafficChart, useAction } from './components';
import type { PageProps } from './monitoring';

export function usePolicy(token: string) {
  const resource = useResource<PolicySnapshot>(token, '/api/policy');
  const [working, setWorking] = useState<PolicySnapshot>();
  const current = working ?? resource.data;
  const action = useAction();
  return {
    current, error: resource.error,
    edit: (change: Partial<Policy>) => { if (current) setWorking({ ...current, policy: { ...current.policy, ...change } }); },
    discard: () => { setWorking(undefined); resource.refresh(); },
    edited: Boolean(working),
    action,
    save: () => current && void action.run(async () => {
      await http(token)('/api/security/policy', { method: 'PUT', ...body(current) });
      setWorking(undefined); resource.refresh();
    }, 'Policy saved.'),
  };
}

type Editor = ReturnType<typeof usePolicy>;

export function SavePolicy({ editor, canEdit }: { editor: Editor; canEdit: boolean }) {
  return <><ErrorText text={editor.error} /><Feedback {...editor.action} />
    {canEdit && <div className="form-actions"><button className="button" type="button" onClick={editor.discard}>Reload policy</button>
      <button className="button primary" type="button" disabled={!editor.edited || editor.action.pending} onClick={editor.save}><Save size={16} />Save policy</button></div>}</>;
}

type NumberKey = { [key in keyof Policy]: Policy[key] extends number ? key : never }[keyof Policy];
export function NumberFields({ fields, editor, canEdit }: { fields: [NumberKey, string][]; editor: Editor; canEdit: boolean }) {
  const policy = editor.current?.policy;
  if (!policy) return <Empty>Loading policy.</Empty>;
  return <div className="form-grid">{fields.map(([key, label]) => <label key={key}>{label}
    <input type="number" min="1" value={policy[key]} disabled={!canEdit}
      onChange={event => editor.edit({ [key]: Number(event.target.value) })} /></label>)}</div>;
}

export function Allowlist({ editor, field, label, canEdit }: {
  editor: Editor; field: 'ipAllowlist' | 'wafAllowlist' | 'botAllowlist'; label: string; canEdit: boolean;
}) {
  const values = editor.current?.policy[field] ?? [];
  return <label>{label}<textarea value={values.join(', ')} disabled={!canEdit}
    onChange={e => editor.edit({ [field]: e.target.value.split(',').map(value => value.trimStart()) })}
    onBlur={() => { if (editor.edited) editor.edit({ [field]: values.map(value => value.trim()).filter(Boolean) }); }} rows={2} /></label>;
}

const levels = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];

export function WafPage({ token, canEdit }: PageProps) {
  const editor = usePolicy(token);
  const [editing, setEditing] = useState<Rule>();
  const [existing, setExisting] = useState<string>();
  const [sample, setSample] = useState('cloudshield-training-marker');
  const [results, setResults] = useState<{ findings: Rule[]; mode: string }>();
  const test = useAction();
  const p = editor.current?.policy;
  if (!p) return <><ErrorText text={editor.error} /><Empty>Loading firewall policy.</Empty></>;
  const categories = [
    ['sql', 'SQL injection'], ['xss', 'Cross-site scripting'], ['traversal', 'Path traversal'], ['command', 'Command injection'],
  ];
  return <>
    <Panel title="Firewall rules" detail={canEdit && <button className="button primary" onClick={() => {
      setExisting(undefined); setEditing({ id: '', category: '', severity: 'HIGH', enabled: true, literal: '' });
    }}><Plus size={16} />New rule</button>}>
      <div className="body-pad form-grid">
        <label>Enforcement mode<select disabled={!canEdit} value={String(p.monitorOnly)} onChange={e => editor.edit({ monitorOnly: e.target.value === 'true' })}>
          <option value="false">Blocking</option><option value="true">Monitor only</option></select></label>
        <Allowlist editor={editor} field="wafAllowlist" canEdit={canEdit} label="WAF bypass paths (comma-separated exact endpoints)" />
      </div>
      <Table columns={['Rule ID', 'Category', 'Severity', 'Match', 'Enabled', '']} rows={p.rules.map(rule => [
        <code>{rule.id}</code>, rule.category, <Chip value={rule.severity} />, rule.literal ?? 'Built-in signature',
        <input type="checkbox" checked={rule.enabled} aria-label={'Enable ' + rule.id} disabled={!canEdit}
          onChange={e => editor.edit({ rules: p.rules.map(item => item.id === rule.id ? { ...item, enabled: e.target.checked } : item) })} />,
        canEdit && <button className="button small" onClick={() => { setExisting(rule.id); setEditing({ ...rule }); }}>Edit</button>,
      ])} />
      <SavePolicy editor={editor} canEdit={canEdit} />
    </Panel>
    {editing && <Panel title={existing ? 'Edit rule' : 'Create literal rule'} className="spaced">
      <form className="body-pad form-grid" onSubmit={e => {
        e.preventDefault();
        editor.edit({ rules: existing ? p.rules.map(rule => rule.id === existing ? editing : rule) : [...p.rules, editing] });
        setEditing(undefined);
      }}>
        <label>Rule ID<input value={editing.id} required disabled={Boolean(existing)} pattern="[a-z][a-z0-9_-]{0,39}"
          onChange={e => setEditing({ ...editing, id: e.target.value })} /></label>
        <label>Category<input value={editing.category} required maxLength={70} onChange={e => setEditing({ ...editing, category: e.target.value })} /></label>
        <label>Severity<select value={editing.severity} onChange={e => setEditing({ ...editing, severity: e.target.value })}>
          {levels.map(level => <option key={level} value={level}>{nice(level)}</option>)}</select></label>
        {editing.literal !== null && <label>Literal text<input minLength={3} maxLength={100} required value={editing.literal}
          onChange={e => setEditing({ ...editing, literal: e.target.value })} /></label>}
        <div className="form-actions"><button type="button" className="button" onClick={() => setEditing(undefined)}>Cancel</button>
          {editing.literal !== null && existing && <button type="button" className="button danger" onClick={() => {
            editor.edit({ rules: p.rules.filter(rule => rule.id !== existing) }); setEditing(undefined);
          }}>Remove rule</button>}
          <button className="button primary" type="submit">Apply to draft</button></div>
      </form>
    </Panel>}
    {canEdit && <Panel title="Rule test" className="spaced">
      <div className="body-pad"><p className="muted">Test an inert text sample against the draft policy.</p>
        <form className="inline-form" onSubmit={e => { e.preventDefault(); void test.run(async () => {
          const response = await http(token)('/api/security/waf/test', { method: 'POST', ...body({ sample, policy: p }) });
          setResults(await response.json());
        }); }}>
          <label>Sample<input value={sample} onChange={e => setSample(e.target.value)} maxLength={1024} /></label>
          <button className="button primary" disabled={test.pending}><FlaskConical size={16} />Test rules</button>
        </form>
        <Feedback {...test} />
        {results && (results.findings.length ? <Table columns={['Rule', 'Category', 'Severity']} rows={results.findings.map(item =>
          [item.id, item.category, <Chip value={item.severity} />])} /> : <p role="status" className="feedback">No rules matched.</p>)}
        <p className="muted tiny">Built-in categories include {categories.map(([, label]) => label).join(', ')}.</p>
      </div>
    </Panel>}
  </>;
}

export function TrafficPage({ token, canEdit, tick }: PageProps) {
  const editor = usePolicy(token);
  const history = useResource<Blocks>(token, '/api/blocks', 5000, tick);
  const summary = useResource<Summary>(token, '/api/overview', 5000, tick);
  return <>
    <ErrorText text={summary.error || history.error} />
    <Panel title="Traffic spikes" detail={summary.data && <span className="muted">{summary.data.perSecond.toFixed(2)} avg req/s</span>}>
      {summary.data ? <TrafficChart data={summary.data} /> : <Empty />}
    </Panel>
    <Panel title="Token bucket configuration" className="spaced"><div className="body-pad">
      <NumberFields editor={editor} canEdit={canEdit} fields={[
        ['ipRate', 'IP refill / second'], ['ipBurst', 'IP bucket capacity'], ['endpointRate', 'IP + endpoint refill / second'],
        ['endpointBurst', 'IP + endpoint capacity'], ['globalEndpointRate', 'Shared endpoint refill / second'],
        ['burstViolations', 'Violations before temporary block'], ['blockSeconds', 'Temporary block duration (seconds)'],
        ['loginFailures', 'Login failures per minute'],
      ]} /></div><SavePolicy editor={editor} canEdit={canEdit} /></Panel>
    <Panel title="Active automatic blocks" className="spaced"><Table columns={['IP address', 'Reason', 'Remaining']} rows={
      (history.data?.active ?? []).filter(item => item.reason === 'Repeated rate-limit violations').map(item =>
        [item.ip, item.reason, Math.ceil(item.ttl / 1000) + ' s'])} /></Panel>
  </>;
}
