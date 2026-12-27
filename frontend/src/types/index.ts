// Core types for GitShield Dashboard

export interface Finding {
  id: string;
  finding_id: string;
  rule_id: string;
  rule_name: string;
  category: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  file_path: string;
  line_number: number;
  commit_sha: string;
  evidence_redacted: string;
  evidence?: string;
  repo: string;
  branch: string;
  scanner: string;
  status: 'new' | 'triaged' | 'investigating' | 'remediated' | 'false_positive' | 'risk_accepted';
  risk_score: number;
  first_seen_at: string;
  last_seen_at: string;
  created_at: string;
  updated_at: string;
  metadata: Record<string, any>;
  correlations: string[];
  attack_paths: string[];
  remediation?: string;
  assignee?: string;
  tags: string[];
}

export interface ScanSummary {
  total_findings: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  by_category: Record<string, number>;
  by_scanner: Record<string, number>;
  by_repo: Record<string, number>;
  trend: 'increasing' | 'decreasing' | 'stable';
}

export interface Asset {
  id: string;
  type: 'repository' | 'application' | 'service' | 'container' | 'infrastructure';
  name: string;
  owner: string;
  team: string;
  criticality: 'critical' | 'high' | 'medium' | 'low';
  environment: 'production' | 'staging' | 'development';
  risk_score: number;
  findings_count: number;
  last_scan: string;
  tags: string[];
  metadata: Record<string, any>;
}

export interface Repository {
  id: string;
  name: string;
  full_name: string;
  owner: string;
  private: boolean;
  default_branch: string;
  language: string;
  stars: number;
  forks: number;
  last_scan: string;
  scan_status: 'pending' | 'running' | 'completed' | 'failed';
  findings_count: number;
  risk_score: number;
}

export interface User {
  id: string;
  username: string;
  email: string;
  full_name: string;
  role: 'admin' | 'analyst' | 'viewer';
  avatar_url?: string;
  teams: string[];
  last_login: string;
  created_at: string;
  /** Effective feature grants decided in the Super Admin control plane. */
  features?: Record<string, boolean>;
  granted_features?: string[];
  services?: string[];
}

export interface Team {
  id: string;
  name: string;
  description: string;
  members: string[];
  repositories: string[];
  alerts_enabled: boolean;
  notification_channels: string[];
}

export interface Alert {
  id: string;
  type: 'finding' | 'scan' | 'compliance' | 'system';
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  title: string;
  message: string;
  source: string;
  finding_id?: string;
  repo?: string;
  acknowledged: boolean;
  acknowledged_by?: string;
  acknowledged_at?: string;
  created_at: string;
  metadata: Record<string, any>;
}

export interface ComplianceReport {
  framework: 'gdpr' | 'soc2' | 'hipaa' | 'pci_dss' | 'iso27001' | 'nist_csf';
  overall_score: number;
  status: 'compliant' | 'partial' | 'non_compliant';
  controls_total: number;
  controls_passed: number;
  controls_failed: number;
  controls_na: number;
  gaps: ComplianceGap[];
  generated_at: string;
  period_start: string;
  period_end: string;
}

export interface ComplianceGap {
  control_id: string;
  control_title: string;
  requirement: string;
  gap_description: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  remediation: string;
  evidence_needed: string[];
}

export interface ScanConfig {
  repo_path: string;
  repo: string;
  branch: string;
  commit_sha?: string;
  
  // Sprint 1
  scan_cloud: boolean;
  scan_github_actions: boolean;
  scan_terraform: boolean;
  scan_container: boolean;
  
  // Sprint 2
  scan_sast: boolean;
  scan_dast: boolean;
  scan_sca: boolean;
  scan_secrets: boolean;
  scan_iac: boolean;
  scan_container_advanced: boolean;
  scan_gitops: boolean;
  scan_policy: boolean;
  
  // Sprint 3
  scan_fips: boolean;
  scan_multi_tenant: boolean;
  scan_compliance: boolean;
  scan_supply_chain: boolean;
  scan_llm_security: boolean;
  scan_attack_paths: boolean;
  scan_aspm: boolean;
  scan_remediation: boolean;
  
  // Config
  cloud_providers: string[];
  policy_frameworks: string[];
  auto_remediate: boolean;
  require_approval: boolean;
}

export interface ScanResult {
  scan_id: string;
  status: 'pending' | 'running' | 'completed' | 'failed';
  started_at: string;
  completed_at?: string;
  duration_seconds?: number;
  total_findings: number;
  findings_by_severity: Record<string, number>;
  findings_by_category: Record<string, number>;
  errors: string[];
}

export interface DashboardStats {
  total_findings: number;
  open_findings: number;
  critical_findings: number;
  high_findings: number;
  repositories_scanned: number;
  repositories_total: number;
  last_scan: string;
  scan_status: 'healthy' | 'degraded' | 'critical';
  compliance_score: number;
  risk_score: number;
}

export interface AttackPath {
  path_id: string;
  risk_score: number;
  entry_point: string;
  crown_jewel: string;
  techniques: string[];
  mitre_techniques: string[];
  steps: AttackPathStep[];
  nodes: AttackPathNode[];
  edges: AttackPathEdge[];
}

export interface AttackPathStep {
  step: number;
  from: string;
  to: string;
  action: string;
  mitre: string[];
  risk: number;
}

export interface AttackPathNode {
  node_id: string;
  node_type: string;
  name: string;
  properties: Record<string, any>;
  risk_score: number;
  is_entry_point: boolean;
  is_crown_jewel: boolean;
}

export interface AttackPathEdge {
  source: string;
  target: string;
  edge_type: string;
  weight: number;
  mitre_techniques: string[];
}

export interface RemediationAction {
  id: string;
  finding_id: string;
  type: 'code_fix' | 'config_change' | 'dependency_update' | 'secret_rotation' | 'permission_change' | 'policy_update';
  status: 'pending' | 'analyzing' | 'generating' | 'testing' | 'creating_pr' | 'awaiting_review' | 'approved' | 'merged' | 'rejected' | 'failed' | 'rolled_back';
  title: string;
  description: string;
  risk_level: 'critical' | 'high' | 'medium' | 'low';
  pr_url?: string;
  pr_number?: number;
  changes: CodeChange[];
  test_results?: TestResults;
  created_at: string;
  completed_at?: string;
  assigned_to?: string;
}

export interface CodeChange {
  file_path: string;
  original_content: string;
  new_content: string;
  change_type: 'replace' | 'insert' | 'delete' | 'move';
  line_start: number;
  line_end: number;
  description: string;
}

export interface TestResults {
  passed: boolean;
  total_tests: number;
  passed_tests: number;
  failed_tests: number;
  duration_seconds: number;
  output: string;
}

export interface ComplianceDashboard {
  frameworks: {
    [key: string]: {
      name: string;
      score: number;
      status: 'compliant' | 'partial' | 'non_compliant';
      controls_total: number;
      controls_passed: number;
      controls_failed: number;
    };
  };
  overall_score: number;
  next_audit: string;
  evidence_collected: number;
  evidence_pending: number;
}

export interface SupplyChainDashboard {
  total_dependencies: number;
  vulnerabilities: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  slsa_compliance: number;
  signed_sboms: number;
  vex_statements: number;
  typosquatting_detected: number;
  dependency_confusion: number;
  unpinned_dependencies: number;
}

export interface LLMSecurityDashboard {
  total_interactions: number;
  total_findings: number;
  by_threat_type: Record<string, number>;
  by_severity: Record<string, number>;
  blocked_attacks: number;
  rag_leakage_detected: number;
  prompt_injections_blocked: number;
}

export interface ASIMetrics {
  total_findings: number;
  by_source: Record<string, number>;
  by_severity: Record<string, number>;
  by_asset_type: Record<string, number>;
  risk_distribution: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  mean_time_to_detect: number;
  mean_time_to_remediate: number;
  risk_score_trend: number[];
  top_assets_at_risk: Array<{
    asset_id: string;
    name: string;
    risk_score: number;
    findings_count: number;
  }>;
}

export interface PaginationParams {
  page: number;
  limit: number;
  sort?: string;
  order?: 'asc' | 'desc';
}

export interface PaginatedResponse<T> {
  data: T[];
  total: number;
  page: number;
  limit: number;
  total_pages: number;
}

export interface ApiError {
  code: string;
  message: string;
  details?: Record<string, any>;
}

export interface WebSocketMessage {
  type: 'finding' | 'scan' | 'alert' | 'compliance' | 'remediation' | 'scan_progress';
  payload: any;
  timestamp: string;
}

export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type FindingStatus = 'new' | 'triaged' | 'investigating' | 'remediated' | 'false_positive' | 'risk_accepted';
export type ScanStatus = 'pending' | 'running' | 'completed' | 'failed';
export type ComplianceStatus = 'compliant' | 'partial' | 'non_compliant' | 'not_applicable';
export type RemediationStatus = 'pending' | 'analyzing' | 'generating' | 'testing' | 'creating_pr' | 'awaiting_review' | 'approved' | 'merged' | 'rejected' | 'failed' | 'rolled_back';

/**
 * Severity -> Tailwind colour *classes*.
 *
 * The values are dropped into `className` on the severity dots and marks, so
 * they have to be class names: a hex value produces a class that matches
 * nothing and the element renders with no colour at all.
 */
export const SEVERITY_COLORS: Record<SeverityLevel, string> = {
  critical: 'bg-red-500',
  high: 'bg-orange-500',
  medium: 'bg-yellow-500',
  low: 'bg-green-500',
  info: 'bg-blue-500',
};

export const SEVERITY_ORDER: SeverityLevel[] = ['critical', 'high', 'medium', 'low', 'info'];

export const STATUS_COLORS: Record<string, string> = {
  new: '#3b82f6',
  triaged: '#3b82f6',
  investigating: '#f97316',
  remediated: '#22c55e',
  false_positive: '#6b7280',
  risk_accepted: '#f59e0b',
};

export const SCAN_STATUS_COLORS: Record<ScanStatus, string> = {
  pending: '#6b7280',
  running: '#3b82f6',
  completed: '#22c55e',
  failed: '#ef4444',
};

export function getSeverityColor(severity: SeverityLevel): string {
  return SEVERITY_COLORS[severity] || SEVERITY_COLORS.info;
}

export function getSeverityOrder(severity: SeverityLevel): number {
  return SEVERITY_ORDER.indexOf(severity);
}

export function sortBySeverity<T extends { severity: SeverityLevel }>(items: T[]): T[] {
  return [...items].sort((a, b) => getSeverityOrder(a.severity) - getSeverityOrder(b.severity));
}

export function formatSeverity(severity: SeverityLevel): string {
  return severity.charAt(0).toUpperCase() + severity.slice(1);
}

export function formatDate(dateString: string): string {
  return new Date(dateString).toLocaleDateString('en-US', {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function formatRelativeTime(dateString: string): string {
  const date = new Date(dateString);
  const now = new Date();
  const diffMs = now.getTime() - date.getTime();
  const diffMins = Math.floor(diffMs / 60000);
  const diffHours = Math.floor(diffMs / 3600000);
  const diffDays = Math.floor(diffMs / 86400000);
  
  if (diffMins < 1) return 'Just now';
  if (diffMins < 60) return `${diffMins}m ago`;
  if (diffHours < 24) return `${diffHours}h ago`;
  if (diffDays < 7) return `${diffDays}d ago`;
  return formatDate(dateString);
}