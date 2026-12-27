// Core types for the GitShield dashboard.

export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type FindingStatus =
  | 'new'
  | 'triaged'
  | 'notified'
  | 'investigating'
  | 'remediated'
  | 'false_positive'
  | 'reopened'
  | 'accepted_risk'
  | 'risk_accepted'
  | string;

export type ScanStatus = 'pending' | 'running' | 'completed' | 'failed' | string;
export type UserRole = 'viewer' | 'analyst' | 'admin';

export interface User {
  id: string | number;
  username: string;
  name?: string;
  full_name?: string;
  email?: string;
  role: UserRole | string;
  avatar_url?: string;
  teams?: string[];
  last_login?: string | null;
  created_at?: string;
}

export interface Finding {
  id: number;
  finding_fingerprint?: string;
  scan_id?: number;
  repository_id?: number;
  monitored_user_id?: number | null;
  severity: SeverityLevel;
  rule_id: string;
  rule_name: string;
  category: string;
  file_path: string;
  file_url?: string;
  commit_sha?: string | null;
  file_hash_sha256?: string | null;
  evidence_redacted?: string;
  evidence?: string;
  match_count?: number;
  risk_score?: number;
  status: FindingStatus;
  company_user_id?: string | null;
  github_username?: string | null;
  email?: string | null;
  department?: string | null;
  repo_full_name?: string;
  repo?: string;
  html_url?: string;
  first_seen_at?: string;
  last_seen_at?: string;
  created_at?: string;
  updated_at?: string;
  [key: string]: any;
}

export interface FindingListResponse {
  findings: Finding[];
  items: Finding[];
  total: number;
  page: number;
  per_page: number;
  total_pages: number;
}

export interface ScanItem {
  id: number;
  scan_uuid: string;
  started_at: string;
  completed_at?: string | null;
  status: ScanStatus;
  total_users: number;
  total_repos: number;
  total_files: number;
  total_findings: number;
  error?: string | null;
}

export interface RepositoryItem {
  id: number;
  repo_full_name: string;
  html_url?: string;
  default_branch?: string;
  visibility?: string;
  monitored_user_id?: number | null;
  github_username?: string | null;
  company_user_id?: string | null;
  last_scanned_at?: string | null;
  last_commit_sha?: string | null;
  finding_count?: number;
  open_finding_count?: number;
  critical_count?: number;
  high_count?: number;
  file_count?: number;
  [key: string]: any;
}

export interface MonitoredUser {
  id: number;
  company_user_id?: string;
  github_username: string;
  email?: string;
  department?: string;
  status?: string;
  approved_by?: string;
  approved_at?: string;
  finding_count?: number;
  [key: string]: any;
}

export interface DashboardStats {
  total_findings?: number;
  open_findings?: number;
  remediated_findings?: number;
  false_positive_findings?: number;
  avg_risk_score?: number;
  by_severity?: Record<string, number>;
  by_status?: Record<string, number>;
  by_category?: Record<string, number>;
  top_repos?: Array<{ repo: string; count: number }>;
  recent_findings?: Finding[];
  [key: string]: any;
}

export interface ApiError {
  code: string;
  message: string;
  details?: Record<string, any>;
  status?: number;
}

/**
 * Severity and status inks are CSS variables so the inline-styled badges
 * follow the active theme (see `index.css`): the light shades are tuned for
 * the dark surface and do not reach the WCAG 1.4.3 ratio on white.
 */
export const SEVERITY_COLORS: Record<SeverityLevel, string> = {
  critical: 'var(--sev-critical)',
  high: 'var(--sev-high)',
  medium: 'var(--sev-medium)',
  low: 'var(--sev-low)',
  info: 'var(--sev-info)',
};

export const SEVERITY_ORDER: SeverityLevel[] = ['critical', 'high', 'medium', 'low', 'info'];

export const STATUS_COLORS: Record<string, string> = {
  new: 'var(--status-new)',
  triaged: 'var(--status-triaged)',
  notified: 'var(--status-notified)',
  investigating: 'var(--status-investigating)',
  remediated: 'var(--status-remediated)',
  false_positive: 'var(--status-false-positive)',
  reopened: 'var(--status-reopened)',
  accepted_risk: 'var(--status-accepted-risk)',
  risk_accepted: 'var(--status-risk-accepted)',
};

export function getSeverityColor(severity: SeverityLevel | string): string {
  return SEVERITY_COLORS[severity as SeverityLevel] || SEVERITY_COLORS.info;
}

export function getSeverityOrder(severity: SeverityLevel | string): number {
  const idx = SEVERITY_ORDER.indexOf(severity as SeverityLevel);
  return idx === -1 ? SEVERITY_ORDER.length : idx;
}

export function sortBySeverity<T extends { severity: SeverityLevel }>(items: T[]): T[] {
  return [...items].sort((a, b) => getSeverityOrder(a.severity) - getSeverityOrder(b.severity));
}

export function formatSeverity(severity: SeverityLevel | string | undefined): string {
  if (!severity) return 'Unknown';
  return severity.charAt(0).toUpperCase() + severity.slice(1);
}

export function formatDate(dateString?: string | null): string {
  if (!dateString) return '-';
  const date = new Date(String(dateString).replace(' ', 'T'));
  if (Number.isNaN(date.getTime())) return String(dateString);
  return date.toLocaleDateString('en-US', {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function formatRelativeTime(dateString?: string | null): string {
  if (!dateString) return '-';
  const date = new Date(String(dateString).replace(' ', 'T'));
  if (Number.isNaN(date.getTime())) return String(dateString);
  const diffMs = Date.now() - date.getTime();
  const diffMins = Math.floor(diffMs / 60000);
  const diffHours = Math.floor(diffMs / 3600000);
  const diffDays = Math.floor(diffMs / 86400000);
  if (diffMins < 1) return 'Just now';
  if (diffMins < 60) return `${diffMins}m ago`;
  if (diffHours < 24) return `${diffHours}h ago`;
  if (diffDays < 7) return `${diffDays}d ago`;
  return formatDate(dateString);
}

export function shortId(value: unknown, max = 12): string {
  const str = String(value ?? '-');
  return str.length > max ? `${str.slice(0, max)}...` : str;
}
