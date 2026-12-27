import { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Bell, Globe, Plug, Save, Server, Shield, Sliders } from 'lucide-react';
import { toast } from 'react-hot-toast';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { useThemeStore } from '../store/theme';
import { useAuthStore } from '../store/auth';
import { formatDate } from '../types';

const TABS = [
  { id: 'alerting', label: 'Alerting', icon: Bell },
  { id: 'detection', label: 'Detection', icon: Sliders },
  { id: 'integrations', label: 'Integrations', icon: Plug },
  { id: 'security', label: 'Security model', icon: Shield },
  { id: 'appearance', label: 'Appearance', icon: Globe },
  { id: 'runtime', label: 'Runtime', icon: Server },
];

const TAB_ALIASES: Record<string, string> = {
  general: 'alerting',
  notifications: 'alerting',
  security: 'security',
  appearance: 'appearance',
  advanced: 'runtime',
  integration: 'integrations',
};

const TEST_CHANNELS = ['email', 'slack', 'teams', 'siem', 'jira', 'servicenow', 'remediation_webhook', 'pagerduty', 'github_app'];
const SEVERITIES = ['low', 'medium', 'high', 'critical'];
const INTEGRATION_LABELS: Record<string, string> = {
  email: 'Email / SMTP',
  slack: 'Slack',
  teams: 'Microsoft Teams',
  siem: 'SIEM',
  jira: 'Jira',
  servicenow: 'ServiceNow',
  misp: 'MISP',
  github: 'GitHub PAT',
  github_webhook: 'GitHub Webhook',
  remediation_webhook: 'Remediation Webhook',
  pagerduty: 'PagerDuty',
  github_app: 'GitHub App',
};

function Toggle({
  label,
  checked,
  onChange,
  disabled,
}: {
  label: string;
  checked: boolean;
  onChange: (value: boolean) => void;
  disabled?: boolean;
}) {
  return (
    <label className="flex items-center justify-between gap-3 py-1.5 cursor-pointer">
      <span className="text-xs text-dark-text">{label}</span>
      <input
        type="checkbox"
        className="w-4 h-4 accent-primary-500"
        checked={checked}
        disabled={disabled}
        onChange={(e) => onChange(e.target.checked)}
      />
    </label>
  );
}

export function Settings() {
  const { theme, setTheme } = useThemeStore();
  const { hasRole, user } = useAuthStore();
  const canEdit = hasRole('analyst');
  // Platform settings are managed by the Super Admin only.
  const isAdmin = hasRole('admin');
  const [tab, setTab] = useState('alerting');
  const [searchParams] = useSearchParams();

  useEffect(() => {
    const requested = TAB_ALIASES[searchParams.get('tab') || ''];
    if (requested && TABS.some((item) => item.id === requested)) setTab(requested);
  }, [searchParams]);
  const { data: settings, loading, reload } = useApiData(
    () => (isAdmin ? api.getSettings() : Promise.resolve(null)),
    [isAdmin]
  );
  const { data: integrationStatus, reload: reloadIntegrations } = useApiData(
    () => (isAdmin ? api.getIntegrationsStatus() : Promise.resolve(null)),
    [isAdmin]
  );
  const { data: runtime } = useApiData<any>(
    () =>
      (isAdmin
        ? Promise.all([
            api.getEbpfStatus().catch(() => ({})),
            api.getGraphqlStatus().catch(() => ({})),
            api.getEnterpriseStatus().catch(() => ({})),
          ])
        : Promise.resolve([] as any[])),
    [isAdmin]
  );
  const [form, setForm] = useState<Record<string, any>>({});
  const [saving, setSaving] = useState(false);
  const [testResults, setTestResults] = useState<Record<string, any>>({});
  const [testing, setTesting] = useState<string | null>(null);

  useEffect(() => {
    if (settings) {
      const root = settings.settings || settings || {};
      setForm({
        alerting: { ...(root.alerting || {}) },
        detection: { ...(root.detection || {}) },
        notifications: { ...(root.notifications || {}) },
      });
    }
  }, [settings]);

  const alerting: Record<string, any> = form.alerting || {};
  const detection: Record<string, any> = form.detection || {};
  const notifications: Record<string, any> = form.notifications || {};
  const persisted = Boolean(settings?.persisted);
  const statusMap: Record<string, any> = integrationStatus || {};
  const ebpf = runtime?.[0] || {};
  const graphql = runtime?.[1] || {};
  const enterprise = runtime?.[2] || {};

  const setField = (section: string, key: string, value: any) => {
    setForm((f) => ({ ...f, [section]: { ...(f[section] || {}), [key]: value } }));
  };

  const save = async () => {
    if (!canEdit) {
      toast.error('Analyst role required to save settings');
      return;
    }
    setSaving(true);
    try {
      await api.saveSettings({ alerting, detection, notifications });
      toast.success('Settings saved');
      reload();
    } catch {
      // handled by client
    } finally {
      setSaving(false);
    }
  };

  const runTest = async (channel: string) => {
    if (!canEdit) {
      toast.error('Analyst role required to test integrations');
      return;
    }
    setTesting(channel);
    try {
      const res = await api.testIntegration(channel);
      const result = res?.results?.[channel] || res;
      setTestResults((t) => ({ ...t, [channel]: { ...result, at: new Date().toISOString() } }));
      const status = result?.status || res?.status || 'tested';
      const message = result?.message || res?.message || status;
      toast(`${channel}: ${message}`, { icon: status === 'ok' || status === 'sent' ? 'OK' : 'i' });
      reloadIntegrations();
    } catch {
      // handled by client
    } finally {
      setTesting(null);
    }
  };

  const saveButton = (label = 'Save settings') => (
    <div className="flex flex-wrap items-center gap-2">
      <button className="btn-primary" onClick={save} disabled={!canEdit || saving}>
        <Save className="w-3.5 h-3.5" /> {saving ? 'Saving...' : label}
      </button>
      {!canEdit && <span className="text-[10px] text-dark-muted">Read-only: analyst or admin role required to save settings.</span>}
      <span className="text-[10px] text-dark-muted">
        {persisted
          ? `Persisted${settings?.updated_by ? ` by ${settings.updated_by}` : ''}${settings?.updated_at ? ` at ${formatDate(settings.updated_at)}` : ''}`
          : `Using environment defaults. Signed in as ${user?.role || 'viewer'}.`}
      </span>
    </div>
  );

  const field = (
    section: string,
    source: Record<string, any>,
    key: string,
    label: string,
    opts: { type?: string; placeholder?: string; step?: string } = {}
  ) => (
    <div key={`${section}.${key}`}>
      <label className="label" htmlFor={`set-${section}-${key}`}>{label}</label>
      <input
        id={`set-${section}-${key}`}
        className="input"
        type={opts.type || 'text'}
        step={opts.step}
        placeholder={opts.placeholder}
        disabled={!canEdit}
        value={source[key] ?? ''}
        onChange={(e) => {
          const raw = e.target.value;
          if (opts.type === 'number') {
            setField(section, key, raw === '' ? '' : Number(raw));
          } else {
            setField(section, key, raw);
          }
        }}
      />
    </div>
  );

  // Platform settings are managed by the Super Admin only.
  if (!isAdmin) {
    return (
      <div className="card p-4 max-w-xl">
        <h1 className="page-title">Super Admin access required</h1>
        <p className="text-[11px] text-dark-muted mt-1">
          Alerting, detection and notification configuration is platform-wide and managed by the Super Admin only.
          Sign in with an account that holds the
          <span className="text-primary-400"> admin </span>
          role to view and change it.
        </p>
        <a className="btn-secondary !text-[11px] !py-1 inline-block mt-3" href="/IRM-dashboard">Back to the dashboard</a>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div>
        <h1 className="page-title">Settings</h1>
        <p className="page-subtitle">Persisted alert, detection, and notification configuration plus integration and runtime truth.</p>
      </div>

      <div className="flex flex-wrap gap-1.5">
        {TABS.map((t) => (
          <button
            key={t.id}
            onClick={() => setTab(t.id)}
            className={`btn-secondary ${tab === t.id ? 'border-primary-500 text-primary-400' : ''}`}
          >
            <t.icon className="w-3.5 h-3.5" /> {t.label}
          </button>
        ))}
      </div>

      {tab === 'alerting' && (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
          <div className="card p-4 space-y-2">
            <h2 className="font-semibold text-dark-text text-sm">Alert channels</h2>
            {loading && !settings ? (
              <p className="text-xs text-dark-muted">Loading settings...</p>
            ) : (
              <>
                <Toggle label="Alerting enabled" checked={Boolean(alerting.enabled)} disabled={!canEdit} onChange={(v) => setField('alerting', 'enabled', v)} />
                <Toggle label="Email alerts enabled" checked={Boolean(alerting.email_enabled)} disabled={!canEdit} onChange={(v) => setField('alerting', 'email_enabled', v)} />
                <div>
                  <label className="label" htmlFor="lbl-minimum-severity">Minimum severity</label>
                  <select
                    className="input"
                    disabled={!canEdit}
                    value={alerting.min_severity ?? 'medium'}
                    onChange={(e) => setField('alerting', 'min_severity', e.target.value)} id="lbl-minimum-severity">
                    {SEVERITIES.map((s) => (
                      <option key={s} value={s}>{s}</option>
                    ))}
                  </select>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                  {field('alerting', alerting, 'smtp_host', 'SMTP host')}
                  {field('alerting', alerting, 'smtp_port', 'SMTP port', { type: 'number' })}
                  {field('alerting', alerting, 'smtp_user', 'SMTP username')}
                  {field('alerting', alerting, 'smtp_from', 'SMTP from address')}
                </div>
                {field('alerting', alerting, 'recipients', 'Alert email recipients (comma separated)')}
                <p className="text-[10px] text-dark-muted">
                  SMTP credentials are read from the server environment; tokens and webhook secrets are never returned by the API.
                </p>
              </>
            )}
          </div>

          <div className="card p-4 space-y-2">
            <h2 className="font-semibold text-dark-text text-sm">Notification channels</h2>
            <Toggle label="Slack alerts" checked={Boolean(notifications.slack_enabled)} disabled={!canEdit} onChange={(v) => setField('notifications', 'slack_enabled', v)} />
            <Toggle label="Microsoft Teams alerts" checked={Boolean(notifications.teams_enabled)} disabled={!canEdit} onChange={(v) => setField('notifications', 'teams_enabled', v)} />
            <Toggle label="Generic webhook alerts" checked={Boolean(notifications.webhook_enabled)} disabled={!canEdit} onChange={(v) => setField('notifications', 'webhook_enabled', v)} />
            <p className="text-[10px] text-dark-muted">
              Channel toggles record operator intent. Delivery still requires the matching server environment variables
              (SLACK_WEBHOOK_URL, TEAMS_WEBHOOK_URL, GENERIC_WEBHOOK_URL), shown truthfully under Integrations.
            </p>
            <div className="pt-1">{saveButton('Save alert settings')}</div>
          </div>
        </div>
      )}

      {tab === 'detection' && (
        <div className="card p-4 space-y-3 max-w-3xl">
          <h2 className="font-semibold text-dark-text text-sm">Detection settings</h2>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
            <div>
              <Toggle
                label="ML detection enabled"
                checked={Boolean(detection.enable_ml_detection)}
                disabled={!canEdit}
                onChange={(v) => setField('detection', 'enable_ml_detection', v)}
              />
              <Toggle
                label="Entropy detection"
                checked={Boolean(detection.enable_entropy)}
                disabled={!canEdit}
                onChange={(v) => setField('detection', 'enable_entropy', v)}
              />
              <Toggle
                label="Verify credentials (live provider check)"
                checked={Boolean(detection.verify_credentials)}
                disabled={!canEdit}
                onChange={(v) => setField('detection', 'verify_credentials', v)}
              />
              <Toggle
                label="External scanners enabled"
                checked={Boolean(detection.enable_external_scanners)}
                disabled={!canEdit}
                onChange={(v) => setField('detection', 'enable_external_scanners', v)}
              />
            </div>
            <div className="space-y-2">
              {field('detection', detection, 'ml_min_confidence', 'ML minimum confidence (0-1)', { type: 'number', step: '0.05' })}
              {field('detection', detection, 'entropy_threshold', 'Entropy threshold', { type: 'number', step: '0.1' })}
              {field('detection', detection, 'max_file_size_kb', 'Max file size (KB)', { type: 'number' })}
            </div>
          </div>
          <p className="text-[10px] text-dark-muted">
            External scanners (trivy, syft, cosign, semgrep, codeql, zap, gitleaks, trufflehog and others) are optional binaries.
            Availability is reported honestly under Runtime.
          </p>
          {saveButton('Save detection settings')}
        </div>
      )}

      {tab === 'integrations' && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
            {[
              ['eBPF mode', ebpf.mode || 'stopped'],
              ['GraphQL', graphql.available ? 'available' : 'not enabled'],
              ['DSPM assets', enterprise.dspm?.assets ?? 0],
              ['Policies', enterprise.policies?.count ?? 0],
            ].map(([label, value]) => (
              <div key={String(label)} className="card p-3">
                <p className="section-label">{String(label)}</p>
                <p className="text-base font-semibold text-dark-text truncate" title={String(value)}>{String(value)}</p>
              </div>
            ))}
          </div>

          <div className="card overflow-hidden">
            <div className="px-4 py-2 border-b border-dark-border flex items-center justify-between">
              <h2 className="font-semibold text-dark-text text-sm">Integrations &amp; runtime status</h2>
              <button className="btn-secondary !px-2 !py-1" onClick={reloadIntegrations}>Refresh</button>
            </div>
            <div className="table-container border-0 rounded-none">
              <table className="table">
                <thead><tr><th>Integration</th><th>Configured</th><th>Details</th><th>Test result</th><th>Action</th></tr></thead>
                <tbody>
                  {Object.keys(statusMap).length === 0 ? (
                    <tr><td colSpan={5} className="text-center text-dark-muted py-5">Integration status unavailable.</td></tr>
                  ) : Object.entries(statusMap).map(([name, info]: [string, any]) => {
                    const testable = TEST_CHANNELS.includes(name);
                    const result = testResults[name];
                    return (
                      <tr key={name}>
                        <td className="text-dark-text">{INTEGRATION_LABELS[name] || name.replace(/_/g, ' ')}</td>
                        <td>
                          {info?.configured ? (
                            <span className="badge badge-low">configured</span>
                          ) : (
                            <span className="badge badge-high">not configured</span>
                          )}
                        </td>
                        <td className="text-dark-muted text-[11px]">
                          {typeof info?.mode === 'string' ? `mode: ${info.mode}` : ''}
                          {typeof info?.type === 'string' ? `type: ${info.type}` : ''}
                          {typeof info?.endpoint === 'string' ? `endpoint: ${info.endpoint}` : ''}
                          {typeof info?.host === 'string' && info.host ? `host: ${info.host}` : ''}
                          {!info?.mode && !info?.type && !info?.endpoint && !info?.host ? '-' : ''}
                        </td>
                        <td className="text-[11px]">
                          {result ? (
                            <span className={result.status === 'ok' || result.status === 'sent' ? 'text-green-400' : 'text-yellow-400'}>
                              {result.status || 'tested'}{result.message ? ` — ${String(result.message).slice(0, 80)}` : ''}
                            </span>
                          ) : (
                            <span className="text-dark-muted">-</span>
                          )}
                        </td>
                        <td>
                          {testable ? (
                            <button
                              className="btn-secondary !px-2 !py-1"
                              disabled={!canEdit || testing === name}
                              onClick={() => runTest(name)}
                            >
                              {testing === name ? 'Testing...' : 'Test'}
                            </button>
                          ) : (
                            <span className="text-[10px] text-dark-muted">n/a</span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            {!canEdit && <p className="px-4 py-2 text-[10px] text-dark-muted border-t border-dark-border">Analyst or admin role required to run integration tests.</p>}
          </div>
        </div>
      )}

      {tab === 'security' && (
        <div className="card p-4 space-y-2 max-w-2xl text-xs text-dark-muted">
          <h2 className="font-semibold text-dark-text text-sm">Token-based security model</h2>
          <p>
            GitShield does not maintain a password database. Dashboard sessions exchange an API bearer token for the
            current principal via <code>/api/auth/login</code> and <code>/api/auth/me</code>.
          </p>
          <p>
            Roles are viewer, analyst, and admin, enforced server-side on every route. Viewer accounts have read-only access;
            analyst accounts can mutate findings and settings; admin accounts can delete policies, import graphs, and execute
            remediation actions. Password change and TOTP 2FA are not implemented; manage token rotation in the server environment.
          </p>
        </div>
      )}

      {tab === 'appearance' && (
        <div className="card p-4 space-y-2 max-w-xl">
          <h2 className="font-semibold text-dark-text text-sm">Theme</h2>
          <div className="flex gap-2">
            {(['system', 'dark', 'light'] as const).map((t) => (
              <button
                key={t}
                className={`btn-secondary capitalize ${theme === t ? 'border-primary-500 text-primary-400' : ''}`}
                onClick={() => setTheme(t)}
              >
                {t}
              </button>
            ))}
          </div>
        </div>
      )}

      {tab === 'runtime' && (
        <div className="space-y-4">
          <div className="card p-4 space-y-2">
            <h2 className="font-semibold text-dark-text text-sm">Runtime &amp; health</h2>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
              {[
                ['eBPF available', ebpf.available ? 'yes' : 'no'],
                ['eBPF mode', ebpf.mode || 'stopped'],
                ['GraphQL', graphql.available ? 'available' : 'not enabled'],
                ['GitHub App', enterprise.github_app?.configured ? 'configured' : 'not configured'],
                ['PagerDuty', enterprise.pagerduty?.configured ? 'configured' : 'not configured'],
                ['AI remediation', enterprise.ai_remediation?.mode || 'advisory'],
                ['Vector collections', enterprise.vector?.collections ?? 0],
                ['UEBA baselines', enterprise.ueba?.baselines ?? 0],
              ].map(([label, value]) => (
                <div key={String(label)} className="track-card flex-col items-start gap-0.5">
                  <span className="section-label">{String(label)}</span>
                  <span className="text-dark-text text-[11px]">{String(value)}</span>
                </div>
              ))}
            </div>
            <p className="text-[10px] text-dark-muted">
              External scanners (trivy, syft, cosign, semgrep, codeql, zap) are optional and reported honestly by the
              tools-status endpoints. HA runs on a single-host SQLite database; FIPS mode requires a FIPS-enabled OpenSSL and is reported as unavailable otherwise.
            </p>
          </div>
          <div className="card p-4 space-y-2">
            <h2 className="font-semibold text-dark-text text-sm">Current settings payload</h2>
            <pre className="p-2.5 rounded-lg bg-dark-bg border border-dark-border text-[11px] text-dark-text overflow-x-auto max-h-72">
              {JSON.stringify(form, null, 2)}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}

export default Settings;
