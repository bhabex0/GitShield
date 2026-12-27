import { useEffect, useState } from 'react';
import { Save, TestTube, Mail, MessageSquare, Smartphone, Globe, Shield, Key, RefreshCw, Clock, Trash2, Cpu, Bell } from 'lucide-react';
import { api } from '@/services/api';
import { useAlerts } from '@/context/AlertContext';
import type { Config } from '@/types';

interface SectionField {
  key: string;
  label: string;
  type: string;
  placeholder: string;
  min?: number;
  max?: number;
  options?: string[];
}

interface Section {
  title: string;
  icon: React.ComponentType<{ className?: string }>;
  fields: SectionField[];
  test?: string;
}

const sections: readonly Section[] = [
  {
    title: 'Slack',
    icon: MessageSquare,
    fields: [
      { key: 'slack_webhook', label: 'Webhook URL', type: 'url', placeholder: 'https://hooks.slack.com/services/...' },
    ],
    test: 'slack',
  },
  {
    title: 'Microsoft Teams',
    icon: MessageSquare,
    fields: [
      { key: 'teams_webhook', label: 'Webhook URL', type: 'url', placeholder: 'https://outlook.office.com/webhook/...' },
    ],
    test: 'teams',
  },
  {
    title: 'Email (SMTP)',
    icon: Mail,
    fields: [
      { key: 'email_smtp', label: 'SMTP Host', type: 'text', placeholder: 'smtp.gmail.com' },
      { key: 'email_port', label: 'Port', type: 'number', placeholder: '587', min: 1, max: 65535 },
      { key: 'email_user', label: 'Username', type: 'text', placeholder: 'security@company.com' },
      { key: 'email_pass', label: 'Password / App Password', type: 'password', placeholder: '••••••••' },
      { key: 'email_to', label: 'Recipients (comma-separated)', type: 'text', placeholder: 'security@company.com, cto@company.com' },
    ],
    test: 'email',
  },
  {
    title: 'SMS (Twilio)',
    icon: Smartphone,
    fields: [
      { key: 'twilio_sid', label: 'Account SID', type: 'text', placeholder: 'ACXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX' },
      { key: 'twilio_token', label: 'Auth Token', type: 'password', placeholder: '••••••••' },
      { key: 'twilio_from', label: 'From Number', type: 'tel', placeholder: '+15551234567' },
      { key: 'twilio_to', label: 'To Numbers (comma-separated)', type: 'text', placeholder: '+15559876543,+15559876544' },
    ],
    test: 'sms',
  },
  {
    title: 'IP Enrichment',
    icon: Globe,
    fields: [
      { key: 'ipinfo_token', label: 'IPInfo Token', type: 'password', placeholder: 'your_token_here' },
    ],
    test: 'ipinfo',
  },
  {
    title: 'Access Control',
    icon: Shield,
    fields: [
      { key: 'allowlist', label: 'Allowlist (comma-separated logins/IDs)', type: 'text', placeholder: 'github-actions[bot], dependabot[bot], your-bot' },
    ],
  },
  {
    title: 'Quiet Hours (UTC)',
    icon: Clock,
    fields: [
      { key: 'quiet_start', label: 'Start Hour (0-23)', type: 'number', placeholder: '0', min: 0, max: 23 },
      { key: 'quiet_end', label: 'End Hour (0-23)', type: 'number', placeholder: '7', min: 0, max: 23 },
    ],
  },
  {
    title: 'AI Autopilot',
    icon: Bell,
    fields: [
      { key: 'ai_autopilot.enabled', label: 'Enable AI Autopilot', type: 'checkbox', placeholder: '' },
      { key: 'ai_autopilot.confidence_threshold', label: 'Confidence Threshold (%)', type: 'number', placeholder: '85', min: 50, max: 100 },
      { key: 'ai_autopilot.severity_threshold', label: 'Min Severity for Auto-Action', type: 'select', placeholder: '', options: ['LOW', 'MED', 'HIGH', 'CRIT'] },
      { key: 'ai_autopilot.require_approval_above', label: 'Require Approval Above', type: 'select', placeholder: '', options: ['LOW', 'MED', 'HIGH', 'CRIT'] },
      { key: 'ai_autopilot.max_actions_per_hour', label: 'Max Auto-Actions/Hour', type: 'number', placeholder: '10', min: 1, max: 100 },
      { key: 'ai_autopilot.notification_on_action', label: 'Notify on Auto-Action', type: 'checkbox', placeholder: '' },
    ],
    test: 'ai_autopilot',
  },
] as const;

// ===== AI Autopilot Section Component =====
function AIPilotSection({
  formData,
  handleChange,
  testing,
  handleTest,
}: {
  formData: Record<string, string | number | boolean>;
  handleChange: (key: string, value: string | number | boolean) => void;
  testing: string | null;
  handleTest: (test: string) => void;
}) {
  const allowedActions = [
    { key: 'block_ip', label: 'Block IP Address', description: 'Block the IP address from accessing the repository', danger: false },
    { key: 'revoke_token', label: 'Revoke Access Token', description: 'Revoke the GitHub access token used in the attack', danger: false },
    { key: 'disable_user', label: 'Disable User Account', description: 'Temporarily disable the user account', danger: true },
    { key: 'lock_repo', label: 'Lock Repository', description: 'Lock the repository to prevent further changes', danger: true },
    { key: 'revert_commit', label: 'Revert Commit', description: 'Automatically revert the malicious commit', danger: true },
    { key: 'block_actor', label: 'Block Actor', description: 'Block the actor from all repositories in the organization', danger: true },
    { key: 'notify_only', label: 'Notify Only', description: 'Send notification without taking action', danger: false },
  ];

  return (
    <div className="space-y-6">
      {/* Enable Toggle */}
      <div className="card p-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-4">
            <div className="w-10 h-10 rounded-lg bg-accent/10 flex items-center justify-center">
              <Bell className="w-5 h-5 text-accent" />
            </div>
            <div>
              <h2 className="font-semibold text-[14px] text-slate-300 uppercase tracking-wider">AI Autopilot</h2>
              <p className="text-fg-tertiary text-sm">Automated threat response with configurable confidence thresholds</p>
            </div>
          </div>
          <label className="relative inline-flex items-center cursor-pointer">
            <input
              type="checkbox"
              aria-label="Enable AI Autopilot"
              checked={Boolean(formData['ai_autopilot.enabled'])}
              onChange={(e) => handleChange('ai_autopilot.enabled', e.target.checked)}
              className="sr-only peer"
            />
            <div className="w-12 h-6 bg-bg-tertiary peer-focus:outline-none peer-focus:ring-2 peer-focus:ring-accent peer-focus:ring-offset-2 peer-focus:ring-offset-bg-primary rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[1px] after:left-[1px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-5 after:w-5 after:transition-all peer-checked:bg-accent"></div>
          </label>
        </div>
      </div>

      {/* Confidence Threshold & Severity */}
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
        <div>
          <label htmlFor="ai-confidence-threshold" className="block text-sm font-medium text-fg-tertiary mb-1">
            Confidence Threshold (%)
          </label>
          <div className="relative">
            <input
              id="ai-confidence-threshold"
              type="range"
              min="50"
              max="100"
              step="5"
              value={Number(formData['ai_autopilot.confidence_threshold'])}
              onChange={(e) => handleChange('ai_autopilot.confidence_threshold', Number(e.target.value))}
              className="w-full h-2 bg-bg-tertiary rounded-full appearance-none slider-accent"
            />
            <div className="flex justify-between text-xs text-fg-tertiary mt-1">
              <span>50%</span>
              <span className="font-mono text-accent font-bold">
                {Number(formData['ai_autopilot.confidence_threshold'])}%
              </span>
              <span>100%</span>
            </div>
            <p className="text-xs text-fg-tertiary mt-1">Minimum confidence required for automatic action</p>
          </div>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div>
            <label htmlFor="ai-severity-threshold" className="block text-sm font-medium text-fg-tertiary mb-1">
              Min Severity for Auto-Action
            </label>
            <select
              id="ai-severity-threshold"
              className="input"
              value={String(formData['ai_autopilot.severity_threshold'])}
              onChange={(e) => handleChange('ai_autopilot.severity_threshold', e.target.value)}
            >
              <option value="LOW">LOW - All threats</option>
              <option value="MED">MED - Medium and above</option>
              <option value="HIGH">HIGH - High and critical only</option>
              <option value="CRIT">CRIT - Critical only</option>
            </select>
          </div>
          <div>
            <label htmlFor="ai-approval-threshold" className="block text-sm font-medium text-fg-tertiary mb-1">
              Require Approval Above
            </label>
            <select
              id="ai-approval-threshold"
              className="input"
              value={String(formData['ai_autopilot.require_approval_above'])}
              onChange={(e) => handleChange('ai_autopilot.require_approval_above', e.target.value)}
            >
              <option value="LOW">LOW - Always require approval</option>
              <option value="MED">MED - Approve MED+</option>
              <option value="HIGH">HIGH - Approve HIGH+</option>
              <option value="CRIT">CRIT - Only CRIT auto-executes</option>
            </select>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
        <div>
          <label htmlFor="ai-max-actions" className="block text-sm font-medium text-fg-tertiary mb-1">
            Max Auto-Actions / Hour
          </label>
          <input
            id="ai-max-actions"
            type="number"
            className="input"
            placeholder="10"
            value={String(formData['ai_autopilot.max_actions_per_hour'])}
            onChange={(e) => handleChange('ai_autopilot.max_actions_per_hour', Number(e.target.value))}
            min="1"
            max="100" />
        </div>
        <div className="flex items-center gap-3">
          <label className="flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={Boolean(formData['ai_autopilot.notification_on_action'])}
              onChange={(e) => handleChange('ai_autopilot.notification_on_action', e.target.checked)}
              className="w-4 h-4 rounded border-border bg-bg-tertiary text-accent focus:ring-2 focus:ring-accent"
            />
            <span className="text-sm text-fg-secondary">Notify on Auto-Action</span>
          </label>
        </div>
      </div>

      {/* Allowed Actions */}
      <div>
        <label className="block text-sm font-medium text-fg-tertiary mb-3">
          Allowed Auto-Actions
        </label>
        <p className="text-xs text-fg-tertiary mb-3">Select which actions the AI can perform automatically. Dangerous actions require higher confidence.</p>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
          {allowedActions.map((action) => (
            <label
              key={action.key}
              className="card p-4 cursor-pointer transition-all"
            >
              <div className="flex items-start gap-3">
                <div className={`w-10 h-10 rounded-lg flex items-center justify-center ${action.danger ? 'bg-danger/10 text-danger-text' : 'bg-accent/10 text-accent-text'}`}>
                  <Shield className="w-5 h-5" />
                </div>
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2">
                    <h3 className="font-medium text-sm">{action.label}</h3>
                    {action.danger && <span className="badge badge-high text-xs">Dangerous</span>}
                  </div>
                  <p className="text-xs text-fg-tertiary mt-0.5">{action.description}</p>
                </div>
                <label className="relative inline-flex items-center cursor-pointer">
                  <input
                    type="checkbox"
                    aria-label={`Allow ${action.label}`}
                    checked={true}
                    onChange={() => {}}
                    className="sr-only peer"
                  />
                  <div className="w-10 h-5 bg-bg-tertiary peer-focus:outline-none peer-focus:ring-2 peer-focus:ring-accent peer-focus:ring-offset-2 peer-focus:ring-offset-bg-primary rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[1px] after:left-[1px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-accent"></div>
                </label>
              </div>
            </label>
          ))}
        </div>
      </div>

      {/* Test Button */}
      <div className="flex justify-end pt-4 border-t border-border">
        <button
          className="btn-secondary"
          onClick={() => handleTest('ai_autopilot')}
          disabled={testing === 'ai_autopilot'}
        >
          {testing === 'ai_autopilot' ? (
            <>
              <div className="loading-spinner w-4 h-4 mr-2" />
              Testing...
            </>
          ) : (
            <>
              <TestTube className="w-4 h-4 mr-2" />
              Test AI Autopilot
            </>
          )}
        </button>
      </div>
    </div>
  );
}

export function Settings() {
  const [config, setConfig] = useState<Partial<Config> & Record<string, any>>({});
  const [testing, setTesting] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const { showToast } = useAlerts();

  const fetchConfig = async () => {
    try {
      const data = await api.getConfig();
      // The API returns nested ai_autopilot + array fields; the form binds
      // flat dotted keys and comma-separated strings.
      const form: Record<string, any> = {};
      for (const [key, value] of Object.entries(data as Record<string, any>)) {
        if (key === 'ai_autopilot' && value && typeof value === 'object') {
          for (const [subKey, subValue] of Object.entries(value as Record<string, any>)) {
            form[`ai_autopilot.${subKey}`] = Array.isArray(subValue) ? subValue.join(', ') : subValue;
          }
          continue;
        }
        form[key] = Array.isArray(value) ? value.join(', ') : value;
      }
      setConfig(form);
    } catch (err) {
      showToast('error', 'Failed to load configuration');
    }
  };

  useEffect(() => {
    fetchConfig();
  }, []);

  const handleChange = (key: string, value: any) => {
    setConfig((prev) => ({ ...prev, [key]: value }));
  };

  const handleSave = async () => {
    setSaving(true);
    try {
      await api.updateConfig(config);
      showToast('success', 'Configuration saved successfully');
    } catch (err) {
      showToast('error', 'Failed to save configuration');
    } finally {
      setSaving(false);
    }
  };

  const handleTest = async (testType: string) => {
    setTesting(testType);
    try {
      await api.testWebhook({ type: testType });
      showToast('success', `${testType} test successful`);
    } catch (err) {
      showToast('error', `${testType} test failed`);
    } finally {
      setTesting(null);
    }
  };

  const renderSection = (section: Section) => {
    if (section.title === 'AI Autopilot') {
      return (
        <AIPilotSection
          key={section.title}
          formData={config}
          handleChange={handleChange}
          testing={testing}
          handleTest={handleTest}
        />
      );
    }

    return (
      <div key={section.title} className="card p-4 space-y-4">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-lg bg-accent/10 flex items-center justify-center">
            <section.icon className="w-5 h-5 text-accent" />
          </div>
          <h2 className="font-semibold text-[14px] text-slate-300 uppercase tracking-wider">{section.title}</h2>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
          {section.fields.map((field) => (
            <div key={field.key} className={field.type === 'checkbox' ? 'sm:col-span-2' : ''}>
              <label htmlFor={`setting-${field.key}`} className="block text-sm font-medium text-fg-tertiary mb-1">
                {field.label}
              </label>
              {field.type === 'select' && field.options ? (
                <select
                  id={`setting-${field.key}`}
                  className="input"
                  value={String(config[field.key] ?? field.placeholder)}
                  onChange={(e) => handleChange(field.key, e.target.value)}
                >
                  {field.options.map((opt) => (
                    <option key={opt} value={opt}>{opt}</option>
                  ))}
                </select>
              ) : field.type === 'checkbox' ? (
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    id={`setting-${field.key}`}
                    type="checkbox"
                    checked={Boolean(config[field.key])}
                    onChange={(e) => handleChange(field.key, e.target.checked)}
                    className="w-4 h-4 rounded border-border bg-bg-tertiary text-accent focus:ring-2 focus:ring-accent"
                  />
                  <span className="text-sm text-fg-secondary">Enabled</span>
                </label>
              ) : (
                <input
                  id={`setting-${field.key}`}
                  type={field.type === 'password' ? 'password' : field.type}
                  className="input"
                  placeholder={field.placeholder}
                  value={config[field.key] ?? ''}
                  onChange={(e) => handleChange(field.key, e.target.value)}
                  min={field.min}
                  max={field.max}
                />
              )}
            </div>
          ))}
        </div>
        {section.test && (
          <div className="flex justify-end pt-4 border-t border-border">
            <button
              className="btn-secondary"
              onClick={() => handleTest(section.test!)}
              disabled={testing === section.test || saving}
            >
              {testing === section.test ? (
                <>
                  <div className="loading-spinner w-4 h-4 mr-2" />
                  Testing...
                </>
              ) : (
                <>
                  <TestTube className="w-4 h-4 mr-2" />
                  Test {section.title}
                </>
              )}
            </button>
          </div>
        )}
      </div>
    );
  };

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-[24px] font-bold tracking-tight text-white">Settings</h1>
          <p className="text-fg-tertiary text-sm mt-2">Configure integrations, notifications, and security policies</p>
        </div>
        <button
          className="btn-primary"
          onClick={handleSave}
          disabled={saving}
        >
          {saving ? (
            <>
              <div className="loading-spinner w-4 h-4 mr-2" />
              Saving...
            </>
          ) : (
            <>
              <Save className="w-4 h-4 mr-2" />
              Save Changes
            </>
          )}
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-4 gap-6">
        <div className="lg:col-span-3 space-y-6">
          {sections.map(renderSection)}
        </div>

        <div className="space-y-6">
          <div className="card p-4">
            <h2 className="font-semibold text-[14px] text-slate-300 uppercase tracking-wider mb-4 flex items-center gap-2">
              <Shield className="w-5 h-5 text-accent" />
              Quick Actions
            </h2>
            <div className="space-y-2">
              <button className="btn-secondary w-full justify-start" onClick={() => handleTest('all')}>
                <TestTube className="w-4 h-4 mr-2" />
                Test All Integrations
              </button>
              <button className="btn-secondary w-full justify-start">
                <RefreshCw className="w-4 h-4 mr-2" />
                Reload Configuration
              </button>
              <button className="btn-secondary w-full justify-start text-danger">
                <Trash2 className="w-4 h-4 mr-2" />
                Reset to Defaults
              </button>
            </div>
          </div>

          <div className="card p-4">
            <h2 className="font-semibold text-[14px] text-slate-300 uppercase tracking-wider mb-4 flex items-center gap-2">
              <Cpu className="w-5 h-5 text-accent" />
              System Status
            </h2>
            <div className="space-y-3 text-sm">
              <div className="flex justify-between">
                <span className="text-fg-tertiary">API Version</span>
                <span className="font-mono text-fg-secondary">v1.0.0</span>
              </div>
              <div className="flex justify-between">
                <span className="text-fg-tertiary">Database</span>
                <span className="badge badge-success">Connected</span>
              </div>
              <div className="flex justify-between">
                <span className="text-fg-tertiary">Detection Engine</span>
                <span className="badge badge-success">Active</span>
              </div>
              <div className="flex justify-between">
                <span className="text-fg-tertiary">Encryption</span>
                <span className="badge badge-success">AES-256-GCM</span>
              </div>
            </div>
          </div>

          <div className="card p-4">
            <h2 className="font-semibold text-[14px] text-slate-300 uppercase tracking-wider mb-4 flex items-center gap-2">
              <Key className="w-5 h-5 text-accent" />
              Security Notes
            </h2>
            <ul className="text-sm text-fg-tertiary space-y-2">
              <li>• Webhook signatures verified with HMAC-SHA256 when a secret is set</li>
              <li>• Allowlist skips trusted bots and service accounts</li>
              <li>• Alerts are linked to their source event for audit</li>
              <li>• Config and events are stored locally in SQLite</li>
              <li>• Protect access to the data directory on the host</li>
            </ul>
          </div>
        </div>
      </div>
    </div>
  );
}

export default Settings;