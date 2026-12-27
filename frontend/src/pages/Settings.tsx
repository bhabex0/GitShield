import { useState } from 'react';
import { useForm } from 'react-hook-form';
import { Save, Eye, EyeOff, Bell, Shield, Key, User, Mail, Globe, HardDrive, ShieldAlert, Wrench, Zap, HardDrive as HardDriveIcon, CheckCircle, Github } from 'lucide-react';
import { useAuthStore } from '../store/auth';
import { useThemeStore } from '../store/theme';
import { CardStat } from '../components/CardStat';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { formatSeverity } from '../types';

const TABS = [
  { id: 'general', label: 'General', icon: Globe },
  { id: 'security', label: 'Security', icon: Shield },
  { id: 'notifications', label: 'Notifications', icon: Bell },
  { id: 'integrations', label: 'Integrations', icon: Wrench },
  { id: 'appearance', label: 'Appearance', icon: Globe },
  { id: 'advanced', label: 'Advanced', icon: HardDriveIcon },
];

export function Settings() {
  const { user, updateUser } = useAuthStore();
  const { theme, setTheme } = useThemeStore();
  const [activeTab, setActiveTab] = useState('general');
  const [isSaving, setIsSaving] = useState(false);
  const [saveSuccess, setSaveSuccess] = useState(false);

  const generalForm = useForm({
    defaultValues: {
      full_name: user?.full_name || '',
      email: user?.email || '',
      company: '',
      timezone: 'UTC',
      language: 'en',
    },
  });
  const { errors: generalErrors } = generalForm.formState;

  const securityForm = useForm({
    defaultValues: {
      current_password: '',
      new_password: '',
      confirm_password: '',
      two_factor: false,
      session_timeout: 30,
    },
  });

  const notificationForm = useForm({
    defaultValues: {
      email_findings: true,
      email_scans: true,
      email_compliance: false,
      email_weekly: true,
      slack_findings: false,
      slack_channel: '',
      webhook_url: '',
    },
  });

  const integrationForm = useForm({
    defaultValues: {
      github_token: '',
      jira_url: '',
      jira_user: '',
      jira_token: '',
      servicenow_url: '',
      servicenow_user: '',
      servicenow_token: '',
      pagerduty_key: '',
      pagerduty_service: '',
      slack_webhook: '',
    },
  });

  const appearanceForm = useForm({
    defaultValues: {
      // The selected theme lives in the theme store (it is persisted), so the
      // form starts from the theme that is actually in effect.
      theme,
      compact_mode: false,
      sidebar_collapsed: false,
      animations: true,
      density: 'comfortable',
    },
  });

  const advancedForm = useForm({
    defaultValues: {
      api_rate_limit: 100,
      data_retention: 90,
      auto_scan: true,
      scan_schedule: '0 2 * * *',
      log_level: 'info',
      api_version: 'v1',
    },
  });

  const handleSave = async (form: any, section: string) => {
    try {
      setIsSaving(true);
      const values = form.getValues();
      // In real app, would call API
      await new Promise(resolve => setTimeout(resolve, 1000));
      setSaveSuccess(true);
      setTimeout(() => setSaveSuccess(false), 3000);
    } catch (error) {
      console.error(`Failed to save ${section}:`, error);
    } finally {
      setIsSaving(false);
    }
  };

  const handleThemeChange = (newTheme: 'light' | 'dark' | 'system') => {
    setTheme(newTheme);
  };

  return (
    <div className="h-full flex flex-col">
      {/* Page Header */}
      <div className="page-header">
        <div>
          <h1 className="page-title">Settings</h1>
          <p className="page-subtitle">Manage your account and preferences</p>
        </div>
        <button 
          className="btn-primary" 
          onClick={() => handleSave(eval(`${activeTab}Form`), activeTab)}
          disabled={isSaving}
        >
          {isSaving ? 'Saving...' : 'Save Changes'}
        </button>
      </div>

      {saveSuccess && (
        <div className="fixed top-20 right-4 z-50 animate-slide-in">
          <div className="bg-green-500/20 border border-green-500/30 text-green-400 px-4 py-3 rounded-lg shadow-lg flex items-center gap-2">
            <CheckCircle className="w-5 h-5" />
            <span>Settings saved successfully</span>
          </div>
        </div>
      )}

      <div className="flex-1 overflow-hidden">
        <div className="flex h-full">
          {/* Sidebar Tabs */}
          <aside className="w-56 bg-dark-card border-r border-dark-border flex-shrink-0 hidden lg:block">
            <nav className="p-4 space-y-1" aria-label="Settings sections">
              {TABS.map(tab => (
                <button
                  key={tab.id}
                  onClick={() => setActiveTab(tab.id)}
                  className={`sidebar-link w-full ${activeTab === tab.id ? 'active' : ''}`}
                >
                  <tab.icon className="w-5 h-5 flex-shrink-0" />
                  <span>{tab.label}</span>
                </button>
              ))}
            </nav>
          </aside>

          {/* Content */}
          <div className="flex-1 overflow-y-auto p-6 lg:p-8">
            {activeTab === 'general' && (
              <form onSubmit={e => { e.preventDefault(); handleSave(generalForm, 'general'); }} className="max-w-2xl space-y-6">
                <div className="card p-6">
                  <h2 className="text-lg font-semibold text-dark-text mb-4 flex items-center gap-2">
                    <User className="w-5 h-5" />
                    Profile Information
                  </h2>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div>
                      <label htmlFor="full_name" className="label">Full Name</label>
                      <input
                        {...generalForm.register('full_name')}
                        type="text"
                        id="full_name"
                        className="input"
                        placeholder="Enter your full name" />
                      {generalErrors.full_name && <p className="text-sm text-red-400 mt-1">{generalErrors.full_name.message}</p>}
                    </div>
                    <div>
                      <label htmlFor="email" className="label">Email Address</label>
                      <input
                        {...generalForm.register('email', { required: 'Email is required', pattern: { value: /^[^@\s]+@[^@\s]+\.[^@\s]+$/, message: 'Invalid email format' } })}
                        type="email"
                        id="email"
                        className="input"
                        placeholder="Enter your email" />
                      {generalErrors.email && <p className="text-sm text-red-400 mt-1">{generalErrors.email.message}</p>}
                    </div>
                    <div>
                      <label htmlFor="company" className="label">Company</label>
                      <input
                        {...generalForm.register('company')}
                        type="text"
                        id="company"
                        className="input"
                        placeholder="Company name" />
                    </div>
                    <div>
                      <label htmlFor="timezone" className="label">Timezone</label>
                      <select
                        {...generalForm.register('timezone')}
                        id="timezone"
                        className="input"
                      >
                        <option value="UTC">UTC</option>
                        <option value="America/New_York">Eastern Time</option>
                        <option value="America/Chicago">Central Time</option>
                        <option value="America/Denver">Mountain Time</option>
                        <option value="America/Los_Angeles">Pacific Time</option>
                        <option value="Europe/London">London</option>
                        <option value="Europe/Paris">Paris</option>
                        <option value="Asia/Tokyo">Tokyo</option>
                        <option value="Asia/Singapore">Singapore</option>
                      </select>
                    </div>
                    <div>
                      <label htmlFor="language" className="label">Language</label>
                      <select
                        {...generalForm.register('language')}
                        id="language"
                        className="input"
                      >
                        <option value="en">English</option>
                        <option value="es">Spanish</option>
                        <option value="fr">French</option>
                        <option value="de">German</option>
                        <option value="ja">Japanese</option>
                        <option value="zh">Chinese</option>
                      </select>
                    </div>
                  </div>
                </div>
              </form>
            )}

            {activeTab === 'security' && (
              <form onSubmit={e => { e.preventDefault(); handleSave(securityForm, 'security'); }} className="max-w-2xl space-y-6">
                <div className="card p-6">
                  <h2 className="text-lg font-semibold text-dark-text mb-4 flex items-center gap-2">
                    <Shield className="w-5 h-5" />
                    Password & Authentication
                  </h2>
                  <div className="space-y-4">
                    <div>
                      <label htmlFor="current_password" className="label">Current Password</label>
                      <input
                        {...securityForm.register('current_password')}
                        type="password"
                        id="current_password"
                        className="input"
                        placeholder="Enter current password" />
                    </div>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      <div>
                        <label htmlFor="new_password" className="label">New Password</label>
                        <input
                          {...securityForm.register('new_password', { minLength: 8 })}
                          type="password"
                          id="new_password"
                          className="input"
                          placeholder="Enter new password" />
                      </div>
                      <div>
                        <label htmlFor="confirm_password" className="label">Confirm New Password</label>
                        <input
                          {...securityForm.register('confirm_password')}
                          type="password"
                          id="confirm_password"
                          className="input"
                          placeholder="Confirm new password" />
                      </div>
                    </div>
                    <div className="flex items-center justify-between p-4 bg-dark-bg/50 rounded-lg">
                      <div>
                        <p className="font-medium text-dark-text">Two-Factor Authentication</p>
                        <p className="text-sm text-dark-muted">Add an extra layer of security</p>
                      </div>
                      <label className="relative inline-flex items-center cursor-pointer">
                        <input
                          {...securityForm.register('two_factor')}
                          type="checkbox"
                          className="sr-only peer"
                        />
                        <div className="w-11 h-6 bg-dark-border peer-focus:ring-2 peer-focus:ring-primary-500 rounded-full peer peer-checked:after:translate-x-full peer-checked:bg-primary-600 peer-checked:border-primary-600 after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:w-5 after:h-5 after:bg-white after:rounded-full after:transition-all peer-checked:after:bg-white peer-checked:after:shadow-sm"></div>
                      </label>
                    </div>
                    <div>
                      <label htmlFor="session_timeout" className="label">Session Timeout (minutes)</label>
                      <select
                        {...securityForm.register('session_timeout')}
                        id="session_timeout"
                        className="input"
                      >
                        <option value="15">15</option>
                        <option value="30">30</option>
                        <option value="60">60</option>
                        <option value="120">120</option>
                        <option value="480">480</option>
                      </select>
                    </div>
                  </div>
                </div>
              </form>
            )}

            {activeTab === 'notifications' && (
              <form onSubmit={e => { e.preventDefault(); handleSave(notificationForm, 'notifications'); }} className="max-w-2xl space-y-6">
                <div className="card p-6">
                  <h2 className="text-lg font-semibold text-dark-text mb-4 flex items-center gap-2">
                    <Bell className="w-5 h-5" />
                    Email Notifications
                  </h2>
                  <div className="space-y-4">
                    <label className="flex items-center gap-3 p-4 bg-dark-bg/50 rounded-lg cursor-pointer hover:bg-dark-border transition-colors">
                      <input
                        {...notificationForm.register('email_findings')}
                        type="checkbox"
                        className="w-4 h-4 rounded border-dark-border bg-dark-card border-dark-border text-primary-600 focus:ring-primary-500"
                      />
                      <div>
                        <p className="font-medium text-dark-text">New Findings</p>
                        <p className="text-sm text-dark-muted">Receive email when new security findings are detected</p>
                      </div>
                    </label>
                    <label className="flex items-center gap-3 p-4 bg-dark-bg/50 rounded-lg cursor-pointer">
                      <input
                        {...notificationForm.register('email_scans')}
                        type="checkbox"
                        className="w-4 h-4 rounded border-dark-border bg-dark-card border-dark-border text-primary-600 focus:ring-primary-500"
                      />
                      <div>
                        <p className="font-medium text-dark-text">Scan Completion</p>
                        <p className="text-sm text-dark-muted">Get notified when scans complete</p>
                      </div>
                    </label>
                    <label className="flex items-center gap-3 p-4 bg-dark-bg/50 rounded-lg cursor-pointer">
                      <input
                        {...notificationForm.register('email_compliance')}
                        type="checkbox"
                        className="w-4 h-4 rounded border-dark-border bg-dark-card border-dark-border text-primary-600 focus:ring-primary-500"
                      />
                      <div>
                        <p className="font-medium text-dark-text">Compliance Reports</p>
                        <p className="text-sm text-dark-muted">Receive compliance report summaries</p>
                      </div>
                    </label>
                    <label className="flex items-center gap-3 p-4 bg-dark-bg/50 rounded-lg cursor-pointer">
                      <input
                        {...notificationForm.register('email_weekly')}
                        type="checkbox"
                        className="w-4 h-4 rounded border-dark-border bg-dark-card border-dark-border text-primary-600 focus:ring-primary-500"
                      />
                      <div>
                        <p className="font-medium text-dark-text">Weekly Digest</p>
                        <p className="text-sm text-dark-muted">Receive weekly security summary</p>
                      </div>
                    </label>
                  </div>
                </div>

                <div className="card p-6">
                  <h2 className="text-lg font-semibold text-dark-text mb-4 flex items-center gap-2">
                    <Mail className="w-5 h-5" />
                    Slack Notifications
                  </h2>
                  <div className="space-y-4">
                    <label className="flex items-center gap-3 p-4 bg-dark-bg/50 rounded-lg cursor-pointer">
                      <input
                        {...notificationForm.register('slack_findings')}
                        type="checkbox"
                        className="w-4 h-4 rounded border-dark-border bg-dark-card border-dark-border text-primary-600 focus:ring-primary-500"
                      />
                      <div>
                        <p className="font-medium text-dark-text">Slack Findings Alerts</p>
                        <p className="text-sm text-dark-muted">Send critical findings to Slack channel</p>
                      </div>
                    </label>
                    <div>
                      <label htmlFor="slack_channel" className="label">Slack Channel</label>
                      <input
                        {...notificationForm.register('slack_channel')}
                        type="text"
                        id="slack_channel"
                        className="input"
                        placeholder="#security-alerts" />
                    </div>
                  </div>
                </div>

                <div className="card p-6">
                  <h2 className="text-lg font-semibold text-dark-text mb-4 flex items-center gap-2">
                    <Globe className="w-5 h-5" />
                    Webhook Integration
                  </h2>
                  <div>
                    <label htmlFor="webhook_url" className="label">Webhook URL</label>
                    <input
                      {...notificationForm.register('webhook_url')}
                      type="url"
                      id="webhook_url"
                      className="input"
                      placeholder="https://your-webhook-endpoint.com" />
                    <p className="text-sm text-dark-muted mt-1">Receive findings via HTTP webhook</p>
                  </div>
                </div>
              </form>
            )}

            {activeTab === 'integrations' && (
              <form onSubmit={e => { e.preventDefault(); handleSave(integrationForm, 'integrations'); }} className="max-w-2xl space-y-6">
                <div className="card p-6">
                  <h2 className="text-lg font-semibold text-dark-text mb-4 flex items-center gap-2">
                    <Github className="w-5 h-5" />
                    GitHub Integration
                  </h2>
                  <div>
                    <label htmlFor="github_token" className="label">GitHub Personal Access Token</label>
                    <div className="relative">
                      <input
                        {...integrationForm.register('github_token')}
                        type="password"
                        id="github_token"
                        className="input pr-10"
                        placeholder="ghp_..." />
                      <button type="button" className="absolute right-3 top-1/2 -translate-y-1/2 text-dark-muted hover:text-dark-text" aria-label="Show GitHub token" title="Show GitHub token"><Eye className="w-5 h-5" />
                      </button>
                    </div>
                    <p className="text-sm text-dark-muted mt-1">Token needs repo, admin:repo_hook, admin:org_hook scopes</p>
                  </div>
                </div>

                <div className="card p-6">
                  <h2 className="text-lg font-semibold text-dark-text mb-4 flex items-center gap-2">
                    <Wrench className="w-5 h-5" />
                    Jira Integration
                  </h2>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div>
                      <label htmlFor="jira_url" className="label">Jira URL</label>
                      <input
                        {...integrationForm.register('jira_url')}
                        type="url"
                        id="jira_url"
                        className="input"
                        placeholder="https://company.atlassian.net" />
                    </div>
                    <div>
                      <label htmlFor="jira_user" className="label">Username/Email</label>
                      <input
                        {...integrationForm.register('jira_user')}
                        type="text"
                        id="jira_user"
                        className="input"
                        placeholder="user@company.com" />
                    </div>
                    <div>
                      <label htmlFor="jira_token" className="label">API Token</label>
                      <div className="relative">
                        <input
                          {...integrationForm.register('jira_token')}
                          type="password"
                          id="jira_token"
                          className="input pr-10"
                          placeholder="API Token" />
                      </div>
                    </div>
                  </div>
                </div>

                <div className="card p-6">
                  <h2 className="text-lg font-semibold text-dark-text mb-4 flex items-center gap-2">
                    <HardDriveIcon className="w-5 h-5" />
                    ServiceNow Integration
                  </h2>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div>
                      <label htmlFor="servicenow_url" className="label">Instance URL</label>
                      <input
                        {...integrationForm.register('servicenow_url')}
                        type="url"
                        id="servicenow_url"
                        className="input"
                        placeholder="https://company.service-now.com" />
                    </div>
                    <div>
                      <label htmlFor="servicenow_user" className="label">Username</label>
                      <input
                        {...integrationForm.register('servicenow_user')}
                        type="text"
                        id="servicenow_user"
                        className="input"
                      />
                    </div>
                    <div>
                      <label htmlFor="servicenow_token" className="label">Password/API Token</label>
                      <div className="relative">
                        <input
                          {...integrationForm.register('servicenow_token')}
                          type="password"
                          id="servicenow_token"
                          className="input pr-10"
                        />
                      </div>
                    </div>
                  </div>
                </div>

                <div className="card p-6">
                  <h2 className="text-lg font-semibold text-dark-text mb-4 flex items-center gap-2">
                    <Zap className="w-5 h-5" />
                    PagerDuty Integration
                  </h2>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div>
                      <label htmlFor="pagerduty_key" className="label">API Key</label>
                      <div className="relative">
                        <input
                          {...integrationForm.register('pagerduty_key')}
                          type="password"
                          id="pagerduty_key"
                          className="input pr-10"
                          placeholder="PagerDuty API Key" />
                      </div>
                    </div>
                    <div>
                      <label htmlFor="pagerduty_service" className="label">Service ID</label>
                      <input
                        {...integrationForm.register('pagerduty_service')}
                        type="text"
                        id="pagerduty_service"
                        className="input"
                        placeholder="Service ID from PagerDuty" />
                    </div>
                  </div>
                </div>

                <div className="card p-6">
                  <h2 className="text-lg font-semibold text-dark-text mb-4 flex items-center gap-2">
                    <Mail className="w-5 h-5" />
                    Slack Webhook
                  </h2>
                  <div>
                    <label htmlFor="slack_webhook" className="label">Webhook URL</label>
                    <input
                      {...integrationForm.register('slack_webhook')}
                      type="url"
                      id="slack_webhook"
                      className="input"
                      placeholder="https://hooks.slack.com/services/..." />
                    <p className="text-sm text-dark-muted mt-1">Incoming webhook URL for Slack notifications</p>
                  </div>
                </div>
              </form>
            )}

            {activeTab === 'appearance' && (
              <form onSubmit={e => { e.preventDefault(); handleSave(appearanceForm, 'appearance'); }} className="max-w-2xl space-y-6">
                <div className="card p-6">
                  <h2 className="text-lg font-semibold text-dark-text mb-4 flex items-center gap-2">
                    <Globe className="w-5 h-5" />
                    Theme
                  </h2>
                  <div className="grid grid-cols-3 gap-4">
                    {(['light', 'dark', 'system'] as const).map(t => (
                      <label
                        key={t}
                        className={`relative cursor-pointer ${appearanceForm.watch('theme') === t ? 'ring-2 ring-primary-500' : ''}`}
                      >
                        <input
                          type="radio"
                          {...appearanceForm.register('theme')}
                          value={t}
                          onChange={() => {
                            // Apply the theme straight away - the radio is the
                            // control, so waiting for "Save Changes" would
                            // leave the switch doing nothing.
                            appearanceForm.setValue('theme', t, { shouldDirty: true });
                            handleThemeChange(t);
                          }}
                          className="sr-only"
                        />
                        <div className={`p-6 rounded-xl border-2 transition-all ${appearanceForm.watch('theme') === t 
                          ? 'border-primary-500 bg-primary-500/10' 
                          : 'border-dark-border hover:border-dark-muted'
                        }`}>
                          <div className={`w-12 h-12 rounded-lg mx-auto mb-3 ${t === 'light' ? 'bg-white border border-dark-border' : t === 'dark' ? 'bg-dark-card border border-dark-border' : 'bg-gradient-to-br from-gray-100 to-gray-900'}`} />
                          <p className="font-medium text-dark-text capitalize">{t}</p>
                          <p className="text-sm text-dark-muted mt-1">
                            {t === 'light' ? 'Always light' : t === 'dark' ? 'Always dark' : 'Follow system'}
                          </p>
                        </div>
                      </label>
                    ))}
                  </div>
                </div>

                <div className="card p-6">
                  <h2 className="text-lg font-semibold text-dark-text mb-4 flex items-center gap-2">
                    <Wrench className="w-5 h-5" />
                    Interface
                  </h2>
                  <div className="space-y-4">
                    <label className="flex items-center gap-3 p-4 bg-dark-bg/50 rounded-lg cursor-pointer">
                      <input
                        {...appearanceForm.register('compact_mode')}
                        type="checkbox"
                        className="w-4 h-4 rounded border-dark-border bg-dark-card border-dark-border text-primary-600 focus:ring-primary-500"
                      />
                      <div>
                        <p className="font-medium text-dark-text">Compact Mode</p>
                        <p className="text-sm text-dark-muted">Reduce padding and spacing</p>
                      </div>
                    </label>
                    <label className="flex items-center gap-3 p-4 bg-dark-bg/50 rounded-lg cursor-pointer">
                      <input
                        {...appearanceForm.register('sidebar_collapsed')}
                        type="checkbox"
                        className="w-4 h-4 rounded border-dark-border bg-dark-card border-dark-border text-primary-600 focus:ring-primary-500"
                      />
                      <div>
                        <p className="font-medium text-dark-text">Collapse Sidebar by Default</p>
                        <p className="text-sm text-dark-muted">Start with collapsed sidebar</p>
                      </div>
                    </label>
                    <label className="flex items-center gap-3 p-4 bg-dark-bg/50 rounded-lg cursor-pointer">
                      <input
                        {...appearanceForm.register('animations')}
                        type="checkbox"
                        className="w-4 h-4 rounded border-dark-border bg-dark-card border-dark-border text-primary-600 focus:ring-primary-500"
                      />
                      <div>
                        <p className="font-medium text-dark-text">Animations</p>
                        <p className="text-sm text-dark-muted">Enable UI animations and transitions</p>
                      </div>
                    </label>
                    <div>
                      <label htmlFor="density" className="label">UI Density</label>
                      <select
                        {...appearanceForm.register('density')}
                        id="density"
                        className="input"
                      >
                        <option value="comfortable">Comfortable</option>
                        <option value="compact">Compact</option>
                        <option value="spacious">Spacious</option>
                      </select>
                    </div>
                  </div>
                </div>
              </form>
            )}

            {activeTab === 'advanced' && (
              <form onSubmit={e => { e.preventDefault(); handleSave(advancedForm, 'advanced'); }} className="max-w-2xl space-y-6">
                <div className="card p-6">
                  <h2 className="text-lg font-semibold text-dark-text mb-4 flex items-center gap-2">
                    <HardDriveIcon className="w-5 h-5" />
                    System
                  </h2>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div>
                      <label htmlFor="api_rate_limit" className="label">API Rate Limit (req/min)</label>
                      <input
                        {...advancedForm.register('api_rate_limit', { valueAsNumber: true })}
                        type="number"
                        id="api_rate_limit"
                        className="input"
                        min="10"
                        max="1000"
                      />
                    </div>
                    <div>
                      <label htmlFor="data_retention" className="label">Data Retention (days)</label>
                      <input
                        {...advancedForm.register('data_retention', { valueAsNumber: true })}
                        type="number"
                        id="data_retention"
                        className="input"
                        min="1"
                        max="3650"
                      />
                    </div>
                    <div>
                      <label htmlFor="scan_schedule" className="label">Auto Scan Schedule (cron)</label>
                      <input
                        {...advancedForm.register('scan_schedule')}
                        type="text"
                        id="scan_schedule"
                        className="input font-mono"
                        placeholder="0 2 * * *" />
                      <p className="text-sm text-dark-muted mt-1">Runs daily at 2 AM UTC by default</p>
                    </div>
                    <div>
                      <label htmlFor="log_level" className="label">Log Level</label>
                      <select
                        {...advancedForm.register('log_level')}
                        id="log_level"
                        className="input"
                      >
                        <option value="debug">Debug</option>
                        <option value="info">Info</option>
                        <option value="warn">Warning</option>
                        <option value="error">Error</option>
                      </select>
                    </div>
                  </div>
                </div>

                <div className="card p-6">
                  <h2 className="text-lg font-semibold text-dark-text mb-4 flex items-center gap-2">
                    <Zap className="w-5 h-5" />
                    Features
                  </h2>
                  <div className="space-y-4">
                    <label className="flex items-center gap-3 p-4 bg-dark-bg/50 rounded-lg cursor-pointer">
                      <input
                        {...advancedForm.register('auto_scan')}
                        type="checkbox"
                        className="w-4 h-4 rounded border-dark-border bg-dark-card border-dark-border text-primary-600 focus:ring-primary-500"
                      />
                      <div>
                        <p className="font-medium text-dark-text">Automatic Scanning</p>
                        <p className="text-sm text-dark-muted">Automatically scan repositories on schedule</p>
                      </div>
                    </label>
                  </div>
                </div>
              </form>
            )}

            {activeTab === 'integrations' && (
              <div className="max-w-4xl space-y-6">
                <h2 className="text-lg font-semibold text-dark-text mb-4 flex items-center gap-2">
                  <Wrench className="w-5 h-5" />
                  Integration Status
                </h2>
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                  {[
                    { name: 'GitHub', icon: Github, status: 'connected', color: 'text-green-400', details: 'Last sync: 2 min ago' },
                    { name: 'Jira', icon: Wrench, status: 'disconnected', color: 'text-gray-400', details: 'Not configured' },
                    { name: 'ServiceNow', icon: HardDriveIcon, status: 'disconnected', color: 'text-gray-400', details: 'Not configured' },
                    { name: 'PagerDuty', icon: Zap, status: 'connected', color: 'text-green-400', details: 'Last alert: 1 hr ago' },
                    { name: 'Slack', icon: Mail, status: 'connected', color: 'text-green-400', details: 'Channel: #security-alerts' },
                    { name: 'ServiceNow CMDB', icon: HardDriveIcon, status: 'disconnected', color: 'text-gray-400', details: 'Not configured' },
                  ].map((item, i) => (
                    <div key={i} className="card p-6">
                      <div className="flex items-center gap-4 mb-4">
                        <div className={`p-3 rounded-xl bg-${item.color}/20`}>
                          <item.icon className={`w-6 h-6 ${item.color}`} />
                        </div>
                        <div>
                          <h3 className="font-semibold text-dark-text">{item.name}</h3>
                          <span className={`text-sm ${item.color}`}>{item.status}</span>
                        </div>
                      </div>
                      <p className="text-sm text-dark-muted mb-4">{item.details}</p>
                      <button className={`btn-secondary w-full ${item.status === 'connected' ? 'bg-green-500/10 border-green-500/20 text-green-400 hover:bg-green-500/20' : ''}`}>
                        {item.status === 'connected' ? 'Configure' : 'Connect'}
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

export default Settings;