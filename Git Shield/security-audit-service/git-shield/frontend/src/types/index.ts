export interface GitHubActor {
  login: string;
  id: number;
  email?: string;
  avatar_url?: string;
  created_at?: string;
}

export interface Repository {
  full_name: string;
  name: string;
  private: boolean;
  owner: { login: string };
}

export interface WebhookEvent {
  id: string;
  action: string;
  actor: GitHubActor;
  repo: Repository;
  ref?: string;
  ref_type?: string;
  commit_sha?: string;
  forced?: boolean;
  timestamp: string;
  ip_address: string;
  ip_info?: IPInfo;
  branch_protection?: boolean;
  files_changed?: number;
  public?: boolean;
  bypass?: boolean;
  member?: GitHubActor;
  rule_name?: string;
}

export interface IPInfo {
  ip: string;
  city?: string;
  region?: string;
  country?: string;
  org?: string;
  loc?: string;
  timezone?: string;
  private?: boolean;
}

export interface Alert {
  id: string;
  event_id: string;
  threat_id: string;
  severity: 'LOW' | 'MED' | 'HIGH' | 'CRIT';
  rule_name: string;
  rule_detail: string;
  message: string;
  created_at: string;
  acknowledged: boolean;
  acknowledged_by?: string;
  acknowledged_at?: string;
  deduplication_key: string;
  actor_login?: string;
  repo_full_name?: string;
}

export interface AnomalyRule {
  name: string;
  description: string;
  condition: string;
  threshold: number;
  window_seconds: number;
  severity: 'LOW' | 'MED' | 'HIGH' | 'CRIT';
}

export interface AIAutopilotConfig {
  enabled: boolean;
  confidence_threshold: number;
  allowed_actions: string[];
  severity_threshold: 'LOW' | 'MED' | 'HIGH' | 'CRIT';
  require_approval_above: 'LOW' | 'MED' | 'HIGH' | 'CRIT';
  max_actions_per_hour: number;
  excluded_repos: string[];
  excluded_actors: string[];
  notification_on_action: boolean;
}

export interface Config {
  webhook_secret: string;
  slack_webhook: string;
  teams_webhook: string;
  email_smtp: string;
  email_port: number;
  email_user: string;
  email_pass: string;
  email_to: string[];
  twilio_sid: string;
  twilio_token: string;
  twilio_from: string;
  twilio_to: string[];
  ipinfo_token: string;
  allowlist: string[];
  quiet_start: number;
  quiet_end: number;
  ai_autopilot: AIAutopilotConfig;
}

export interface DashboardStats {
  total_events: number;
  alerts_24h: number;
  alerts_by_severity: Record<string, number>;
  top_actors: Array<{ login: string; count: number }>;
  top_ips: Array<{ ip: string; count: number }>;
  events_by_action: Array<{ action: string; count: number }>;
}

export interface PaginatedResponse<T> {
  data: T[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export interface WebSocketMessage {
  type: 'alert' | 'event' | 'stats' | 'config';
  payload: Alert | WebhookEvent | DashboardStats | Config;
}