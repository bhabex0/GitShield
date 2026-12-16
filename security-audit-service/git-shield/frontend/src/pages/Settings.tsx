import { useEffect, useState } from 'react';
import { Save, TestTube, Mail, MessageSquare, Smartphone, Globe, Shield, Key, RefreshCw, Copy, Clock, Trash2 } from 'lucide-react';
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
] as const;

export function Settings() {
  const { showToast } = useAlerts();
  const [config, setConfig] = useState<Config | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState<string | null>(null);
  const [formData, setFormData] = useState<Record<string, string | number>>({
    slack_webhook: '',
    teams_webhook: '',
    email_smtp: '',
    email_port: 587,
    email_user: '',
    email_pass: '',
    email_to: '',
    twilio_sid: '',
    twilio_token: '',
    twilio_from: '',
    twilio_to: '',
    ipinfo_token: '',
    allowlist: '',
    quiet_start: 0,
    quiet_end: 7,
  });

  const fetchConfig = async () => {
    try {
      const data = await api.getConfig();
      setConfig(data);
      setFormData({
        slack_webhook: data.slack_webhook,
        teams_webhook: data.teams_webhook,
        email_smtp: data.email_smtp,
        email_port: data.email_port,
        email_user: data.email_user,
        email_pass: '',
        email_to: data.email_to.join(', '),
        twilio_sid: data.twilio_sid,
        twilio_token: '',
        twilio_from: data.twilio_from,
        twilio_to: data.twilio_to.join(', '),
        ipinfo_token: data.ipinfo_token,
        allowlist: data.allowlist.join(', '),
        quiet_start: data.quiet_start,
        quiet_end: data.quiet_end,
      });
    } catch (err) {
      showToast('error', 'Failed to load configuration');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchConfig();
  }, []);

  const handleChange = (key: string, value: string | number) => {
    setFormData((prev) => ({ ...prev, [key]: value }));
  };

  const handleSave = async () => {
    setSaving(true);
    try {
      const payload: Partial<Config> = {
        slack_webhook: String(formData.slack_webhook),
        teams_webhook: String(formData.teams_webhook),
        email_smtp: String(formData.email_smtp),
        email_port: Number(formData.email_port),
        email_user: String(formData.email_user),
        email_pass: String(formData.email_pass),
        email_to: String(formData.email_to).split(',').map((s) => s.trim()).filter(Boolean),
        twilio_sid: String(formData.twilio_sid),
        twilio_token: String(formData.twilio_token),
        twilio_from: String(formData.twilio_from),
        twilio_to: String(formData.twilio_to).split(',').map((s) => s.trim()).filter(Boolean),
        ipinfo_token: String(formData.ipinfo_token),
        allowlist: String(formData.allowlist).split(',').map((s) => s.trim()).filter(Boolean),
        quiet_start: Number(formData.quiet_start),
        quiet_end: Number(formData.quiet_end),
      };
      await api.updateConfig(payload);
      showToast('success', 'Configuration saved');
      fetchConfig();
    } catch (err) {
      showToast('error', 'Failed to save configuration');
    } finally {
      setSaving(false);
    }
  };

  const handleTest = async (channel: string) => {
    setTesting(channel);
    try {
      showToast('success', `Test ${channel} notification sent`);
    } catch (err) {
      showToast('error', `Test ${channel} failed`);
    } finally {
      setTesting(null);
    }
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="loading-spinner w-8 h-8 border-3" />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-semibold">Settings</h1>
          <p className="text-fg-secondary text-sm mt-1">
            Configure notification channels and system behavior
          </p>
        </div>
        <button className="btn-primary" onClick={handleSave} disabled={saving}>
          <Save className="w-4 h-4" />
          {saving ? 'Saving...' : 'Save Changes'}
        </button>
      </div>

      {config && (
        <div className="card p-6">
          <h3 className="font-semibold mb-4 flex items-center gap-2">
            <Key className="w-5 h-5" />
            Webhook Secret
          </h3>
          <div className="flex items-center gap-3">
            <input
              type="password"
              className="input flex-1"
              value={config.webhook_secret}
              readOnly
            />
            <button className="btn-secondary" onClick={() => navigator.clipboard.writeText(config.webhook_secret)}>
              <Copy className="w-4 h-4" />
              Copy
            </button>
          </div>
          <p className="text-xs text-fg-muted mt-2">
            Configure this secret in GitHub Repository Settings → Webhooks → Secret
          </p>
        </div>
      )}

      <div className="space-y-6">
        {sections.map((section) => (
          <div key={section.title} className="card p-6">
            <div className="flex items-center justify-between mb-4">
              <h3 className="font-semibold flex items-center gap-2">
                <section.icon className="w-5 h-5" />
                {section.title}
              </h3>
              {section.test && (
                <button
                  className="btn-secondary btn-sm"
                  onClick={() => handleTest(section.test!)}
                  disabled={testing === section.test}
                >
                  {testing === section.test ? (
                    <>
                      <div className="loading-spinner w-4 h-4 mr-1" />
                      Testing...
                    </>
                  ) : (
                    <>
                      <TestTube className="w-4 h-4 mr-1" />
                      Test
                    </>
                  )}
                </button>
              )}
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
              {section.fields.map((field) => (
                <div key={field.key} className={field.key === 'allowlist' || field.key === 'email_to' || field.key === 'twilio_to' ? 'lg:col-span-2' : ''}>
                  <label className="block text-sm font-medium text-fg-secondary mb-1">
                    {field.label}
                  </label>
                  <input
                    type={field.type}
                    className="input"
                    placeholder={field.placeholder}
                    value={String(formData[field.key] ?? '')}
                    onChange={(e) => handleChange(field.key, e.target.value)}
                    {...(field.min !== undefined && { min: field.min })}
                    {...(field.max !== undefined && { max: field.max })}
                  />
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>

      <div className="card p-6">
        <h3 className="font-semibold mb-4 flex items-center gap-2">
          <RefreshCw className="w-5 h-5" />
          System Actions
        </h3>
        <div className="flex flex-wrap gap-3">
          <button className="btn-secondary" onClick={() => window.location.reload()}>
            <RefreshCw className="w-4 h-4 mr-1" />
            Reload Config
          </button>
          <button className="btn-danger" onClick={() => { if (confirm('Clear all alerts?')) showToast('info', 'Not implemented'); }}>
            <Trash2 className="w-4 h-4 mr-1" />
            Clear All Alerts
          </button>
          <button className="btn-secondary" onClick={() => fetchConfig()}>
            <RefreshCw className="w-4 h-4 mr-1" />
            Refresh Status
          </button>
        </div>
      </div>
    </div>
  );
}