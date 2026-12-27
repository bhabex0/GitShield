import type {
  WebhookEvent,
  Alert,
  AnomalyRule,
  Config,
  DashboardStats,
  PaginatedResponse,
  GitHubActor,
  Repository,
} from '@/types';

// Generate mock data for demo purposes
const mockActors: GitHubActor[] = [
  { login: 'security-bot', id: 1, email: 'security@company.com', avatar_url: '', created_at: '2023-01-15T10:00:00Z' },
  { login: 'dev-alice', id: 2, email: 'alice@company.com', avatar_url: '', created_at: '2022-06-20T14:30:00Z' },
  { login: 'dev-bob', id: 3, email: 'bob@company.com', avatar_url: '', created_at: '2022-11-05T09:15:00Z' },
  { login: 'ci-runner', id: 4, email: 'ci@company.com', avatar_url: '', created_at: '2023-03-10T11:00:00Z' },
  { login: 'release-manager', id: 5, email: 'releases@company.com', avatar_url: '', created_at: '2022-08-22T16:45:00Z' },
  { login: 'contractor-john', id: 6, email: 'john@contractor.com', avatar_url: '', created_at: '2024-01-10T08:00:00Z' },
];

const mockRepos: Repository[] = [
  { full_name: 'company/core-api', name: 'core-api', private: true, owner: { login: 'company' } },
  { full_name: 'company/frontend-app', name: 'frontend-app', private: true, owner: { login: 'company' } },
  { full_name: 'company/infrastructure', name: 'infrastructure', private: true, owner: { login: 'company' } },
  { full_name: 'company/docs', name: 'docs', private: false, owner: { login: 'company' } },
  { full_name: 'company/mobile-app', name: 'mobile-app', private: true, owner: { login: 'company' } },
];

const mockActions = ['push', 'pull_request', 'force_push', 'fork', 'create', 'delete', 'release', 'member', 'public'];

function randomItem<T>(arr: T[]): T {
  return arr[Math.floor(Math.random() * arr.length)];
}

function randomDateWithin(hours: number): string {
  const now = new Date();
  const past = new Date(now.getTime() - Math.random() * hours * 60 * 60 * 1000);
  return past.toISOString();
}

function generateMockEvents(count: number, hours: number): WebhookEvent[] {
  const events: WebhookEvent[] = [];
  for (let i = 0; i < count; i++) {
    const actor = randomItem(mockActors);
    const repo = randomItem(mockRepos);
    const action = randomItem(mockActions);
    const timestamp = randomDateWithin(hours);
    const forced = action === 'force_push' && Math.random() > 0.7;
    
    events.push({
      id: `evt_${Date.now()}_${i}_${Math.random().toString(36).slice(2, 8)}`,
      action,
      actor,
      repo,
      ref: action === 'push' ? `refs/heads/${['main', 'develop', 'feature/auth', 'feature/api', 'hotfix/login'][Math.floor(Math.random() * 5)]}` : undefined,
      commit_sha: `abc${Math.random().toString(16).slice(2, 10)}`,
      forced,
      timestamp,
      ip_address: `${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`,
      ip_info: {
        ip: '',
        city: ['San Francisco', 'New York', 'London', 'Berlin', 'Tokyo', 'Sydney'][Math.floor(Math.random() * 6)],
        region: ['CA', 'NY', 'England', 'Berlin', 'Tokyo', 'NSW'][Math.floor(Math.random() * 6)],
        country: ['US', 'US', 'GB', 'DE', 'JP', 'AU'][Math.floor(Math.random() * 6)],
        org: ['Cloudflare', 'AWS', 'Google Cloud', 'DigitalOcean', 'Azure'][Math.floor(Math.random() * 5)],
        loc: '0,0',
        timezone: 'UTC',
        private: false,
      },
      branch_protection: Math.random() > 0.5,
      files_changed: Math.floor(Math.random() * 50),
      public: Math.random() > 0.8,
      bypass: Math.random() > 0.95,
      rule_name: Math.random() > 0.7 ? randomItem(['clone_rate', 'force_push_protected', 'auth_failures', 'secret_exposure']) : undefined,
    });
  }
  return events.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
}

function generateMockAlerts(count: number): Alert[] {
  const severities: Alert['severity'][] = ['LOW', 'MED', 'HIGH', 'CRIT'];
  const rules = [
    { name: 'clone_rate', detail: 'Excessive repository clones detected' },
    { name: 'force_push_protected', detail: 'Force push to protected branch' },
    { name: 'fork_then_mass_push', detail: 'Fork followed by massive push' },
    { name: 'new_account', detail: 'New account accessing repository' },
    { name: 'auth_failures', detail: 'Multiple failed authentication attempts' },
    { name: 'webhook_tampering', detail: 'Webhook configuration modified' },
    { name: 'secret_exposure', detail: 'Potential secret exposed in commit' },
  ];
  
  const alerts: Alert[] = [];
  for (let i = 0; i < count; i++) {
    const rule = randomItem(rules);
    const severity = randomItem(severities);
    const acknowledged = Math.random() > 0.6;
    const createdAt = randomDateWithin(24);
    
    alerts.push({
      id: `alt_${Date.now()}_${i}_${Math.random().toString(36).slice(2, 8)}`,
      event_id: `evt_${Date.now()}_${i}`,
      threat_id: `thr_${Math.random().toString(36).slice(2, 12)}`,
      severity,
      rule_name: rule.name,
      rule_detail: rule.detail,
      message: `[${severity}] ${rule.detail}\nRepository: company/core-api\nActor: dev-alice\nTime: ${new Date(createdAt).toLocaleString()}`,
      created_at: createdAt,
      acknowledged,
      acknowledged_by: acknowledged ? 'security-analyst' : undefined,
      acknowledged_at: acknowledged ? new Date(new Date(createdAt).getTime() + Math.random() * 3600000).toISOString() : undefined,
      deduplication_key: `dedup_${rule.name}_${Math.random().toString(36).slice(2, 8)}`,
    });
  }
  return alerts.sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime());
}

function generateMockRules(): AnomalyRule[] {
  return [
    { name: 'clone_rate', description: 'Detect excessive repository clones', condition: 'clone_rate', threshold: 10, window_seconds: 300, severity: 'HIGH' },
    { name: 'force_push_protected', description: 'Force push to protected branch', condition: 'force_push_protected', threshold: 1, window_seconds: 0, severity: 'CRIT' },
    { name: 'fork_then_mass_push', description: 'Fork followed by massive push', condition: 'fork_then_mass_push', threshold: 50, window_seconds: 3600, severity: 'HIGH' },
    { name: 'new_account', description: 'New account accessing repository', condition: 'new_account', threshold: 1, window_seconds: 86400, severity: 'MED' },
    { name: 'auth_failures', description: 'Multiple failed authentication attempts', condition: 'auth_failures', threshold: 5, window_seconds: 300, severity: 'HIGH' },
    { name: 'webhook_tampering', description: 'Webhook configuration modified', condition: 'webhook_tampering', threshold: 1, window_seconds: 0, severity: 'CRIT' },
    { name: 'secret_exposure', description: 'Potential secret exposed in commit', condition: 'secret_exposure', threshold: 1, window_seconds: 0, severity: 'CRIT' },
  ];
}

function generateMockConfig(): Config {
  return {
    webhook_secret: 'demo-webhook-secret',
    slack_webhook: '',
    teams_webhook: '',
    email_smtp: 'smtp.gmail.com',
    email_port: 587,
    email_user: 'security@company.com',
    email_pass: '',
    email_to: ['security@company.com', 'cto@company.com'],
    twilio_sid: '',
    twilio_token: '',
    twilio_from: '',
    twilio_to: [],
    ipinfo_token: '',
    allowlist: ['github-actions[bot]', 'dependabot[bot]', 'renovate[bot]'],
    quiet_start: 0,
    quiet_end: 7,
    ai_autopilot: {
      enabled: false,
      confidence_threshold: 85,
      allowed_actions: ['block_ip', 'revoke_token', 'notify_only'],
      severity_threshold: 'HIGH',
      require_approval_above: 'HIGH',
      max_actions_per_hour: 10,
      excluded_repos: [],
      excluded_actors: [],
      notification_on_action: true,
    },
  };
}

function generateMockStats(hours: number): DashboardStats {
  const events = generateMockEvents(500, hours);
  const alerts = generateMockAlerts(50);
  
  const alertsBySeverity: Record<string, number> = { LOW: 0, MED: 0, HIGH: 0, CRIT: 0 };
  alerts.forEach(a => { alertsBySeverity[a.severity]++ });
  
  const actorCounts = new Map<string, number>();
  events.forEach(e => { actorCounts.set(e.actor.login, (actorCounts.get(e.actor.login) || 0) + 1); });
  const topActors = Array.from(actorCounts.entries())
    .map(([login, count]) => ({ login, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 10);
    
  const ipCounts = new Map<string, number>();
  events.forEach(e => { ipCounts.set(e.ip_address, (ipCounts.get(e.ip_address) || 0) + 1); });
  const topIPs = Array.from(ipCounts.entries())
    .map(([ip, count]) => ({ ip, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 10);
    
  const actionCounts = new Map<string, number>();
  events.forEach(e => { actionCounts.set(e.action, (actionCounts.get(e.action) || 0) + 1); });
  const eventsByAction = Array.from(actionCounts.entries())
    .map(([action, count]) => ({ action, count }))
    .sort((a, b) => b.count - a.count);

  return {
    total_events: events.length,
    alerts_24h: alerts.length,
    alerts_by_severity: alertsBySeverity,
    top_actors: topActors,
    top_ips: topIPs,
    events_by_action: eventsByAction,
  };
}

// Mock API that simulates network delay and returns mock data
const MOCK_DELAY = 300;

function mockRequest<T>(data: T): Promise<T> {
  return new Promise(resolve => setTimeout(() => resolve(data), MOCK_DELAY));
}

export const mockApi = {
  // Events
  getEvents: (params?: {
    page?: number;
    page_size?: number;
    action?: string;
    actor?: string;
    severity?: string;
    from?: string;
    to?: string;
  }) => {
    const hours = 24;
    const events = generateMockEvents(500, hours);
    let filtered = events;
    
    if (params?.action) filtered = filtered.filter(e => e.action === params.action);
    if (params?.actor) filtered = filtered.filter(e => e.actor.login.includes(params.actor!));
    if (params?.severity) filtered = filtered.filter(e => e.rule_name === params.severity);
    
    const page = params?.page || 1;
    const pageSize = params?.page_size || 25;
    const start = (page - 1) * pageSize;
    const end = start + pageSize;
    
    return mockRequest<PaginatedResponse<WebhookEvent>>({
      data: filtered.slice(start, end),
      total: filtered.length,
      page,
      page_size: pageSize,
      total_pages: Math.ceil(filtered.length / pageSize),
    });
  },

  getEvent: (_id: string) => mockRequest<WebhookEvent>(generateMockEvents(1, 24)[0]),

  // Alerts
  getAlerts: (params?: {
    page?: number;
    page_size?: number;
    severity?: string;
    acknowledged?: boolean;
    from?: string;
    to?: string;
  }) => {
    let alerts = generateMockAlerts(100);
    
    if (params?.severity) alerts = alerts.filter(a => a.severity === params.severity);
    if (params?.acknowledged !== undefined) alerts = alerts.filter(a => a.acknowledged === params.acknowledged);
    
    const page = params?.page || 1;
    const pageSize = params?.page_size || 25;
    const start = (page - 1) * pageSize;
    const end = start + pageSize;
    
    return mockRequest<PaginatedResponse<Alert>>({
      data: alerts.slice(start, end),
      total: alerts.length,
      page,
      page_size: pageSize,
      total_pages: Math.ceil(alerts.length / pageSize),
    });
  },

  getAlert: (_id: string) => mockRequest<Alert>(generateMockAlerts(1)[0]),

  acknowledgeAlert: (id: string, user: string) => mockRequest<Alert>({
    ...generateMockAlerts(1)[0],
    id,
    acknowledged: true,
    acknowledged_by: user,
    acknowledged_at: new Date().toISOString(),
  }),

  // Rules
  getRules: () => mockRequest<AnomalyRule[]>(generateMockRules()),

  getRule: (name: string) => mockRequest<AnomalyRule>(generateMockRules().find(r => r.name === name)!),

  createRule: (rule: AnomalyRule) => mockRequest<AnomalyRule>(rule),

  updateRule: (_name: string, rule: Partial<AnomalyRule>) => mockRequest<AnomalyRule>({ ...generateMockRules()[0], ...rule, name: rule.name ?? generateMockRules()[0].name }),

  deleteRule: (_name: string) => mockRequest<void>(undefined),

  // Config
  getConfig: () => mockRequest<Config>(generateMockConfig()),

  updateConfig: (config: Partial<Config>) => mockRequest<Config>({ ...generateMockConfig(), ...config }),

  // Stats
  getStats: (hours = 24) => mockRequest<DashboardStats>(generateMockStats(hours)),

  // Health
  health: () => mockRequest<{ status: string; version: string }>({ status: 'ok', version: '1.0.0' }),

  // Webhook test
  testWebhook: (_payload: unknown) => mockRequest<{ success: boolean; alerts_generated: number }>({ success: true, alerts_generated: Math.floor(Math.random() * 5) }),
};