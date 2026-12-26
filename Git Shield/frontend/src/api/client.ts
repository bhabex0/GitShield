import axios, { AxiosError, AxiosInstance, InternalAxiosRequestConfig } from 'axios';
import { toast } from 'react-hot-toast';
import type { ApiError } from '../types';

const API_BASE_URL = (import.meta as any).env?.VITE_API_URL || '/api';

export class ApiRequestError extends Error {
  code: string;
  details?: Record<string, any>;
  status?: number;

  constructor(error: ApiError) {
    super(error.message);
    this.name = 'ApiRequestError';
    this.code = error.code;
    this.details = error.details;
    this.status = error.status;
  }
}

class ApiClient {
  private client: AxiosInstance;
  private token: string | null = null;

  constructor() {
    this.client = axios.create({
      baseURL: API_BASE_URL,
      headers: { 'Content-Type': 'application/json' },
      timeout: 45000,
    });

    this.client.interceptors.request.use((config: InternalAxiosRequestConfig) => {
      const token = this.getToken();
      if (token) {
        config.headers.Authorization = `Bearer ${token}`;
      }
      return config;
    });

    this.client.interceptors.response.use(
      (response) => response,
      (error: AxiosError) => {
        if (error.response?.status === 401) {
          this.clearToken();
          if (window.location.pathname !== '/login') {
            window.location.href = '/login';
          }
        }
        return Promise.reject(error);
      }
    );
  }

  // Product-wide session keys: the IRM/Analyst/Viewer/Super-Admin dashboards
  // and the common login page all use 'gitshield-token' / 'glm_token'; this
  // app historically used 'auth_token'. Read any of them, write all of them,
  // so a session established in any workspace is honored everywhere.
  static TOKEN_KEYS = ['auth_token', 'gitshield-token', 'glm_token'] as const;

  setToken(token: string | null) {
    this.token = token;
    try {
      for (const key of ApiClient.TOKEN_KEYS) {
        if (token) localStorage.setItem(key, token);
        else localStorage.removeItem(key);
      }
    } catch { /* storage may be disabled */ }
  }

  getToken(): string | null {
    if (!this.token) {
      try {
        for (const key of ApiClient.TOKEN_KEYS) {
          const value = localStorage.getItem(key);
          if (value) {
            this.token = value;
            break;
          }
        }
      } catch { /* storage may be disabled */ }
    }
    return this.token;
  }

  clearToken() {
    this.token = null;
    try {
      for (const key of ApiClient.TOKEN_KEYS) localStorage.removeItem(key);
    } catch { /* storage may be disabled */ }
  }

  isAuthenticated(): boolean {
    return !!this.getToken();
  }

  private handleError(error: AxiosError): never {
    const data = error.response?.data as any;
    const detail = data?.detail ?? data?.message;
    const message =
      (typeof detail === 'string' && detail) ||
      (Array.isArray(detail) ? detail.map((d: any) => d.msg || JSON.stringify(d)).join(', ') : '') ||
      error.message ||
      'Request failed';
    const apiError = new ApiRequestError({
      code: data?.code || String(error.response?.status || 'UNKNOWN_ERROR'),
      message,
      details: data?.details,
      status: error.response?.status,
    });
    toast.error(apiError.message);
    throw apiError;
  }

  private async request<T>(method: string, url: string, data?: any, params?: Record<string, any>): Promise<T> {
    try {
      const response = await this.client.request<T>({ method, url, data, params });
      return response.data;
    } catch (error) {
      this.handleError(error as AxiosError);
    }
  }

  get<T = any>(url: string, params?: Record<string, any>): Promise<T> {
    return this.request<T>('GET', url, undefined, params);
  }

  post<T = any>(url: string, data?: any): Promise<T> {
    return this.request<T>('POST', url, data ?? {});
  }

  put<T = any>(url: string, data?: any): Promise<T> {
    return this.request<T>('PUT', url, data ?? {});
  }

  patch<T = any>(url: string, data?: any): Promise<T> {
    return this.request<T>('PATCH', url, data ?? {});
  }

  delete<T = any>(url: string): Promise<T> {
    return this.request<T>('DELETE', url);
  }

  deleteWithBody<T = any>(url: string, data?: any): Promise<T> {
    return this.request<T>('DELETE', url, data ?? {});
  }

  /** Download a protected endpoint as a browser file. */
  async download(path: string, filename: string): Promise<void> {
    const token = this.getToken();
    const response = await fetch(`${API_BASE_URL}${path}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : undefined,
    });
    if (!response.ok) {
      let message = `Download failed (${response.status})`;
      try {
        const body = await response.json();
        message = body?.detail || body?.message || message;
      } catch {
        // ignore non-JSON error body
      }
      toast.error(message);
      throw new Error(message);
    }
    const blob = await response.blob();
    const objectUrl = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = objectUrl;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
  }

  // -------------------------------------------------------------------------
  // Health, workspace & dashboard
  // -------------------------------------------------------------------------
  getHealth() {
    return this.get('/health');
  }
  getHealthDetailed() {
    return this.get('/health/detailed');
  }
  getVersion() {
    return this.get('/version');
  }
  getStats() {
    return this.get('/stats');
  }
  getStatsSummary() {
    return this.get('/stats/summary');
  }
  getWorkspaceStatus() {
    return this.get('/workspace/status');
  }
  getRecentNotifications(limit = 20) {
    return this.get('/notifications/recent', { limit });
  }
  getAudit(limit = 200) {
    return this.get('/audit', { limit });
  }

  // -------------------------------------------------------------------------
  // Auth
  // -------------------------------------------------------------------------
  async login(username: string, credential: string): Promise<{ token: string; token_type: string; user: any }> {
    const response = await this.post<{ token: string; token_type: string; user: any }>('/auth/login', {
      username,
      password: credential,
      token: credential,
    });
    this.setToken(response.token);
    return response;
  }
  async logout(): Promise<void> {
    try {
      await this.post('/auth/logout', {});
    } finally {
      this.clearToken();
    }
  }
  getCurrentUser(): Promise<any> {
    return this.get('/auth/me');
  }

  // -------------------------------------------------------------------------
  // Findings
  // -------------------------------------------------------------------------
  getFindings(params?: {
    page?: number;
    per_page?: number;
    limit?: number;
    severity?: string;
    status?: string;
    rule_id?: string;
    search?: string;
  }): Promise<any> {
    return this.get('/findings', params);
  }
  getFindingStats(): Promise<any> {
    return this.get('/findings/stats');
  }
  getFinding(id: string | number): Promise<any> {
    return this.get(`/findings/${id}`);
  }
  updateFinding(id: string | number, data: any): Promise<any> {
    return this.patch(`/findings/${id}`, data);
  }
  bulkUpdateFindings(ids: Array<string | number>, status: string): Promise<any> {
    return this.post('/findings/bulk', { ids, status });
  }
  triageFinding(id: string | number, status: string): Promise<any> {
    return this.post(`/findings/${id}/triage`, { status });
  }
  escalateFinding(id: string | number): Promise<any> {
    return this.post(`/findings/${id}/escalate`, {});
  }
  remediateFinding(id: string | number, notes = ''): Promise<any> {
    return this.post(`/findings/${id}/remediate`, { notes });
  }

  // -------------------------------------------------------------------------
  // Scans
  // -------------------------------------------------------------------------
  getScans(): Promise<any> {
    return this.get('/scans');
  }
  getScan(id: string | number): Promise<any> {
    return this.get(`/scans/${encodeURIComponent(String(id))}`);
  }
  triggerScan(): Promise<any> {
    return this.post('/scan/trigger', {});
  }
  getScanSchedules(): Promise<any> {
    return this.get('/scan/schedules');
  }
  createScanSchedule(data: { name: string; interval_minutes: number; enabled?: boolean }): Promise<any> {
    return this.post('/scan/schedules', data);
  }
  deleteScanSchedule(id: string): Promise<any> {
    return this.delete(`/scan/schedules/${encodeURIComponent(id)}`);
  }

  // -------------------------------------------------------------------------
  // Repositories
  // -------------------------------------------------------------------------
  getRepositories(): Promise<any> {
    return this.get('/repositories');
  }
  getRepository(id: string | number): Promise<any> {
    return this.get(`/repositories/${id}`);
  }

  // -------------------------------------------------------------------------
  // Monitored users / dashboard users
  // -------------------------------------------------------------------------
  getUsers(): Promise<any> {
    return this.get('/monitored-users');
  }
  addUser(data: Record<string, any>): Promise<any> {
    return this.post('/monitored-users', data);
  }
  importUsersCsv(csvText: string): Promise<any> {
    return this.post('/monitored-users/import-csv', { csv_text: csvText });
  }
  getOffboardedUsers(): Promise<any> {
    return this.get('/users/offboarded');
  }
  offboardUser(userId: number, action: 'offboard' | 'reactivate'): Promise<any> {
    return this.post(`/users/${userId}/offboard`, { action });
  }
  verifyGithubProfile(username: string): Promise<any> {
    return this.get(`/github/profile/${encodeURIComponent(username)}`);
  }
  registerDashboardUser(data: { username: string; email?: string; role?: string }): Promise<any> {
    return this.post('/users/register', data);
  }

  // -------------------------------------------------------------------------
  // Settings
  // -------------------------------------------------------------------------
  getSettings(): Promise<any> {
    return this.get('/settings');
  }
  saveSettings(data: Record<string, any>): Promise<any> {
    return this.post('/settings/alert', data);
  }
  getDevopsStatus(): Promise<any> {
    return this.get('/devops/status');
  }
  getIntegrationsStatus(): Promise<any> {
    return this.get('/integrations/status');
  }
  testIntegration(channel: string): Promise<any> {
    return this.post('/integrations/test', { channel });
  }

  // -------------------------------------------------------------------------
  // Compliance & exports
  // -------------------------------------------------------------------------
  getComplianceReport(framework: string): Promise<any> {
    return this.get(`/compliance-report/${encodeURIComponent(framework)}`);
  }
  generateComplianceReport(body: {
    framework: string;
    period_start?: string | null;
    period_end?: string | null;
  }): Promise<any> {
    return this.post('/compliance-report', body);
  }
  getLegalComplianceReport(framework: string): Promise<any> {
    return this.get('/compliance/report', { framework });
  }
  exportEvidencePackage() {
    return this.download('/export/evidence-package', 'gitshield-evidence-package.json');
  }
  exportFindingsCsv() {
    return this.download('/export/csv', 'gitshield-findings.csv');
  }
  exportSarif() {
    return this.download('/export/sarif', 'gitshield-findings.sarif');
  }
  exportEvidenceLedger() {
    return this.download('/evidence/ledger/export', 'gitshield-evidence-ledger.json');
  }

  // -------------------------------------------------------------------------
  // Enterprise dashboard & orchestrator
  // -------------------------------------------------------------------------
  getEnterpriseDashboard(): Promise<any> {
    return this.get('/enterprise/dashboard');
  }
  runEnterpriseScan(config: Record<string, any>): Promise<any> {
    return this.post('/enterprise/scan', config);
  }
  getEnterpriseScanStatus(scanId: string): Promise<any> {
    return this.get(`/enterprise/scan/status/${encodeURIComponent(scanId)}`);
  }
  getSprint1ToolsStatus(): Promise<any> {
    return this.get('/enterprise/sprint1/tools/status');
  }
  runSprint1Scan(config: Record<string, any>): Promise<any> {
    return this.post('/enterprise/sprint1/scan', config);
  }

  // -------------------------------------------------------------------------
  // Remediation
  // -------------------------------------------------------------------------
  getRemediationActions(): Promise<any> {
    return this.get('/remediation/actions');
  }
  createRemediationPlan(findingId: number, data: Record<string, any> = {}): Promise<any> {
    return this.post('/remediation/execute', { finding_id: findingId, ...data });
  }
  executeRemediation(findingId: number, data: Record<string, any> = {}): Promise<any> {
    return this.post('/remediation/execute', { finding_id: findingId, ...data });
  }

  // -------------------------------------------------------------------------
  // HA / DR
  // -------------------------------------------------------------------------
  getHAStatus(): Promise<any> {
    return this.get('/enterprise/ha/status');
  }
  getHAHealth(): Promise<any> {
    return this.get('/enterprise/ha/health');
  }
  getReplicationLag(): Promise<any> {
    return this.get('/enterprise/ha/replication/lag');
  }
  listBackups(jobId?: string): Promise<any> {
    return this.get('/enterprise/ha/backups', jobId ? { job_id: jobId } : undefined);
  }
  triggerBackup(config: Record<string, any> = {}): Promise<any> {
    return this.post('/enterprise/ha/backup', config);
  }
  scheduleBackup(config: Record<string, any>): Promise<any> {
    return this.post('/enterprise/ha/backup/schedule', config);
  }
  triggerReplicationSync(): Promise<any> {
    return this.post('/enterprise/ha/replication/sync', {});
  }
  triggerFailover(replicaPath: string): Promise<any> {
    return this.post('/enterprise/ha/failover', { replica_path: replicaPath });
  }

  // -------------------------------------------------------------------------
  // DAST
  // -------------------------------------------------------------------------
  triggerDastScan(config: { target_url: string; repo?: string; use_zap?: boolean; use_custom?: boolean }): Promise<any> {
    return this.post('/enterprise/dast/scan', config);
  }
  getDastToolsStatus(): Promise<any> {
    return this.get('/enterprise/dast/tools/status');
  }

  // -------------------------------------------------------------------------
  // Policy, GitOps, reports, FIPS, tenants
  // -------------------------------------------------------------------------
  evaluatePolicy(policyName: string | null, input: Record<string, any>): Promise<any> {
    return this.post('/enterprise/sprint2/policy/evaluate', policyName ? { policy_name: policyName, input } : { input });
  }
  syncArgoCD(appName: string, wait = true): Promise<any> {
    return this.post('/enterprise/sprint2/argocd/sync', { app_name: appName, wait });
  }
  getArgoCDStatus(appName: string): Promise<any> {
    return this.get(`/enterprise/sprint2/argocd/status/${encodeURIComponent(appName)}`);
  }
  getApiVersions(): Promise<any> {
    return this.get('/enterprise/sprint2/api/versions');
  }
  scheduleReport(config: Record<string, any>): Promise<any> {
    return this.post('/enterprise/sprint2/reports/schedule', config);
  }
  listReports(): Promise<any> {
    return this.get('/enterprise/sprint2/reports');
  }
  deleteReport(reportId: string): Promise<any> {
    return this.delete(`/enterprise/sprint2/reports/${encodeURIComponent(reportId)}`);
  }
  enableFIPS(): Promise<any> {
    return this.post('/enterprise/sprint3/fips/enable', {});
  }

  // -------------------------------------------------------------------------
  // Evidence, coverage, features, operations
  // -------------------------------------------------------------------------
  getEvidenceSummary(): Promise<any> {
    return this.get('/evidence/summary');
  }
  getEvidenceLedger(limit = 100): Promise<any> {
    return this.get('/evidence/ledger', { limit });
  }
  verifyEvidenceLedger(): Promise<any> {
    return this.get('/evidence/ledger/verify');
  }
  getCoverageReport(): Promise<any> {
    return this.get('/coverage/report');
  }
  getFeatures(): Promise<any> {
    return this.get('/features');
  }
  getGatewayServices(): Promise<any> {
    return this.get('/gateway/services');
  }
  getGatewayConfig(): Promise<any> {
    return this.get('/gateway/config');
  }
  updateGatewayService(key: string, body: Record<string, any>): Promise<any> {
    return this.post(`/gateway/services/${encodeURIComponent(key)}`, body);
  }
  getRbacUsers(): Promise<any> {
    return this.get('/rbac/users');
  }
  getRbacRoles(): Promise<any> {
    return this.get('/rbac/roles');
  }
  getRbacFeatures(): Promise<any> {
    return this.get('/rbac/features');
  }
  createRbacUser(body: Record<string, any>): Promise<any> {
    return this.post('/rbac/users', body);
  }
  updateRbacUser(id: string, body: Record<string, any>): Promise<any> {
    return this.patch(`/rbac/users/${encodeURIComponent(id)}`, body);
  }
  deleteRbacUser(id: string, purge = true): Promise<any> {
    return this.deleteWithBody(`/rbac/users/${encodeURIComponent(id)}`, { purge });
  }
  rotateRbacToken(id: string): Promise<any> {
    return this.post(`/rbac/users/${encodeURIComponent(id)}/token`, {});
  }
  setFeatureEnabled(key: string, enabled: boolean): Promise<any> {
    return this.post('/rbac/features', { key, enabled });
  }
  getAuthMe(): Promise<any> {
    return this.get('/auth/me');
  }
  getIncidents(): Promise<any> {
    return this.get('/incidents');
  }
  createIncident(data: Record<string, any>): Promise<any> {
    return this.post('/incidents', data);
  }
  getIncidentDetail(id: number): Promise<any> {
    return this.get(`/incidents/${id}`);
  }
  setIncidentFindingStatus(campaignId: number, findingId: number, status: string): Promise<any> {
    return this.post(`/incidents/${campaignId}/findings/${findingId}/status`, { status });
  }
  getSLABreaches(): Promise<any> {
    return this.get('/sla/breaches');
  }
  getOnCall(): Promise<any> {
    return this.get('/oncall');
  }
  rotateOnCall(): Promise<any> {
    return this.post('/on-call/rotate', {});
  }
  getNhiSummary(): Promise<any> {
    return this.get('/nhi/summary');
  }
  getNhiInventory(): Promise<any> {
    return this.get('/nhi/inventory');
  }
  getAlertSuppressionStats(): Promise<any> {
    return this.get('/alert-suppression/stats');
  }
  getAlertSuppressionEvents(limit = 100): Promise<any> {
    return this.get('/alert-suppression/events', { limit });
  }
  testAlertSuppression(payload: Record<string, any>): Promise<any> {
    return this.post('/alert-suppression/test', payload);
  }
  getRotationStats(): Promise<any> {
    return this.get('/rotation/stats');
  }
  getRotationCases(limit = 100): Promise<any> {
    return this.get('/rotation/cases', { limit });
  }
  getRotationCase(caseId: string): Promise<any> {
    return this.get(`/rotation/cases/${encodeURIComponent(caseId)}`);
  }
  updateRotationCase(caseId: string, status: string, notes = ''): Promise<any> {
    return this.post(`/rotation/cases/${encodeURIComponent(caseId)}/status`, { status, notes });
  }
  addRotationNote(caseId: string, note: string): Promise<any> {
    return this.post(`/rotation/cases/${encodeURIComponent(caseId)}/note`, { note });
  }
  getDarkWebAlerts(): Promise<any> {
    return this.get('/dark-web/alerts');
  }
  correlateDarkWeb(alertId?: number): Promise<any> {
    return this.post('/dark-web/correlate', alertId ? { alert_id: alertId } : {});
  }
  getActivity(params?: Record<string, any>): Promise<any> {
    return this.get('/activity', params);
  }
  getActivityAnalytics(days = 30): Promise<any> {
    return this.get('/activity/analytics', { days });
  }
  getActivityAlerts(): Promise<any> {
    return this.get('/activity/alerts');
  }
  collectActivity(githubUsername: string): Promise<any> {
    return this.post('/activity/collect', { github_username: githubUsername });
  }
  getOsintProfile(username: string): Promise<any> {
    return this.get(`/osint/profile/${encodeURIComponent(username)}`);
  }
  getOsintLeads(): Promise<any> {
    return this.get('/osint/leads');
  }
  createOsintLead(data: Record<string, any>): Promise<any> {
    return this.post('/osint/leads', data);
  }
  getSettingsIntegrations(): Promise<any> {
    return this.get('/integrations/status');
  }
  getDetectionRules(): Promise<any> {
    return this.get('/detection/rules');
  }
  createDetectionRule(data: Record<string, any>): Promise<any> {
    return this.post('/detection/rules', data);
  }
  testDetectionRules(content: string): Promise<any> {
    return this.post('/detection/rules/test', { content, file_path: 'sample.txt' });
  }
  runPushProtectionScan(filePath: string, content: string): Promise<any> {
    return this.post('/push-protection/scan', { file_path: filePath, content });
  }
  getSbomPlatform(): Promise<any> {
    return this.get('/sbom/platform');
  }
  getPostIncidentReviews(): Promise<any> {
    return this.get('/post-incident-reviews');
  }
  createPostIncidentReview(data: Record<string, any>): Promise<any> {
    return this.post('/post-incident-reviews', data);
  }
  getMCPManifest(): Promise<any> {
    return this.get('/mcp/manifest');
  }
  getSLAReport(): Promise<any> {
    return this.get('/sla/report');
  }
  getNhiGovernanceReport(): Promise<any> {
    return this.get('/nhi/governance-report');
  }
  getMetrics(): Promise<any> {
    return this.get('/metrics');
  }
  getMobileStatus(): Promise<any> {
    return this.get('/mobile/status');
  }
  getExtensionStatus(): Promise<any> {
    return this.get('/extension/status');
  }

  // -------------------------------------------------------------------------
  // Enterprise extensions: DSPM, graph, CIEM/KSPM, vector, UEBA, eBPF
  // -------------------------------------------------------------------------
  getDspmSummary(): Promise<any> {
    return this.get('/dspm/summary');
  }
  getDspmAssets(sensitivity?: string): Promise<any> {
    return this.get('/dspm/assets', sensitivity ? { sensitivity } : undefined);
  }
  scanDspmContent(body: Record<string, any>): Promise<any> {
    return this.post('/dspm/scan', body);
  }

  getGraphSummary(): Promise<any> {
    return this.get('/graph/summary');
  }
  getGraphNodes(limit = 500): Promise<any> {
    return this.get('/graph/nodes', { limit });
  }
  getGraphEdges(limit = 1000): Promise<any> {
    return this.get('/graph/edges', { limit });
  }
  getGraphLineage(nodeId: string, direction = 'both', maxDepth = 10): Promise<any> {
    return this.get(`/graph/lineage/${encodeURIComponent(nodeId)}`, { direction, max_depth: maxDepth });
  }
  getGraphImpact(nodeId: string, maxDepth = 5): Promise<any> {
    return this.get(`/graph/impact/${encodeURIComponent(nodeId)}`, { max_depth: maxDepth });
  }
  getGraphAttackPaths(entryPoints: string, crownJewels: string, maxDepth = 6): Promise<any> {
    return this.get('/graph/attack-paths', {
      entry_points: entryPoints,
      crown_jewels: crownJewels,
      max_depth: maxDepth,
    });
  }
  analyzeCiem(payload: Record<string, any>): Promise<any> {
    return this.post('/ciem/analyze', payload);
  }
  analyzeKspm(payload: Record<string, any>): Promise<any> {
    return this.post('/kspm/analyze', payload);
  }
  importGraph(payload: Record<string, any>): Promise<any> {
    return this.post('/graph/import', payload);
  }

  getVectorCollections(): Promise<any> {
    return this.get('/vector/collections');
  }
  vectorIndex(body: Record<string, any>): Promise<any> {
    return this.post('/vector/index', body);
  }
  vectorIndexFindings(limit = 100): Promise<any> {
    return this.post('/vector/index-findings', { limit });
  }
  vectorSearch(body: Record<string, any>): Promise<any> {
    return this.post('/vector/search', body);
  }

  getUebaStats(): Promise<any> {
    return this.get('/ueba/stats');
  }
  ingestUebaEvents(events: any[], threshold = 3.0): Promise<any> {
    return this.post('/ueba/events', { events, threshold });
  }
  getUebaAlerts(limit = 100): Promise<any> {
    return this.get('/ueba/alerts', { limit });
  }
  getUebaBaselines(limit = 100): Promise<any> {
    return this.get('/ueba/baselines', { limit });
  }
  getUebaAnomalies(threshold = 3.0): Promise<any> {
    return this.get('/ueba/anomalies', { threshold });
  }

  getEbpfStatus(): Promise<any> {
    return this.get('/ebpf/status');
  }
  startEbpf(simulate = false): Promise<any> {
    return this.post('/ebpf/start', { simulate });
  }
  stopEbpf(): Promise<any> {
    return this.post('/ebpf/stop', {});
  }
  getEbpfEvents(limit = 50): Promise<any> {
    return this.get('/ebpf/events', { limit });
  }

  // -------------------------------------------------------------------------
  // Policy authoring, AI remediation advisory, platform integrations
  // -------------------------------------------------------------------------
  getPolicies(): Promise<any> {
    return this.get('/policies');
  }
  addPolicy(body: Record<string, any>): Promise<any> {
    return this.post('/policies', body);
  }
  createPolicyFromText(body: Record<string, any>): Promise<any> {
    return this.post('/policies/from-text', body);
  }
  evaluateLocalPolicies(body: { rule_id?: string; input: Record<string, any> }): Promise<any> {
    return this.post('/policies/evaluate', body);
  }
  testPolicy(body: Record<string, any>): Promise<any> {
    return this.post('/policies/test', body);
  }
  deletePolicy(ruleId: string): Promise<any> {
    return this.delete(`/policies/${encodeURIComponent(ruleId)}`);
  }

  getAiRemediationStatus(): Promise<any> {
    return this.get('/ai-remediation/status');
  }
  createAiRemediationPlan(body: Record<string, any>): Promise<any> {
    return this.post('/ai-remediation/plan', body);
  }
  getAiRemediationPlans(): Promise<any> {
    return this.get('/ai-remediation/plans');
  }
  getAiRemediationActions(): Promise<any> {
    return this.get('/ai-remediation/actions');
  }
  createAiRemediationAction(planId: string): Promise<any> {
    return this.post('/ai-remediation/actions', { plan_id: planId });
  }
  executeAiRemediationAction(actionId: string): Promise<any> {
    return this.post(`/ai-remediation/actions/${encodeURIComponent(actionId)}/execute`, {});
  }
  rollbackAiRemediationAction(actionId: string): Promise<any> {
    return this.post(`/ai-remediation/actions/${encodeURIComponent(actionId)}/rollback`, {});
  }

  getGithubAppStatus(): Promise<any> {
    return this.get('/github-app/status');
  }
  listGithubAppInstallations(): Promise<any> {
    return this.post('/github-app/installations', {});
  }
  getPagerDutyStatus(): Promise<any> {
    return this.get('/pagerduty/status');
  }
  testPagerDuty(): Promise<any> {
    return this.post('/pagerduty/test', {});
  }
  triggerPagerDuty(body: Record<string, any>): Promise<any> {
    return this.post('/pagerduty/trigger', body);
  }
  getGraphqlStatus(): Promise<any> {
    return this.get('/graphql/status');
  }
  getComplianceFrameworks(): Promise<any> {
    return this.get('/compliance/frameworks');
  }
  getEnterpriseScans(limit = 20): Promise<any> {
    return this.get('/enterprise/scans', { limit });
  }
  getEnterpriseStatus(): Promise<any> {
    return this.get('/enterprise/status');
  }

  // -------------------------------------------------------------------------
  // Sprint 1-3 scans & automation
  // -------------------------------------------------------------------------
  getCloudScans(limit = 20): Promise<any> {
    return this.get('/scans/cloud', { limit });
  }
  runCloudScan(body: Record<string, any>): Promise<any> {
    return this.post('/scans/cloud', body);
  }
  getSprint1Scans(limit = 20): Promise<any> {
    return this.get('/scans/sprint1', { limit });
  }
  runSprint1RepoScan(body: Record<string, any>): Promise<any> {
    return this.post('/scans/sprint1', body);
  }
  getSprint2Scans(limit = 20): Promise<any> {
    return this.get('/scans/sprint2', { limit });
  }
  runSprint2Scan(body: Record<string, any>): Promise<any> {
    return this.post('/scans/sprint2', body);
  }
  runSprint2Changes(body: Record<string, any>): Promise<any> {
    return this.post('/scans/sprint2/changes', body);
  }
  getSprint3Scans(limit = 20): Promise<any> {
    return this.get('/scans/sprint3', { limit });
  }
  runSprint3Scan(body: Record<string, any>): Promise<any> {
    return this.post('/scans/sprint3', body);
  }
  fipsHash(data: string, algorithm = 'sha256'): Promise<any> {
    return this.post('/enterprise/sprint3/fips/hash', { data, algorithm });
  }
  fipsEncrypt(plaintext: string, key?: string): Promise<any> {
    return this.post('/enterprise/sprint3/fips/encrypt', { plaintext, key });
  }
  fipsDecrypt(payload: Record<string, any>): Promise<any> {
    return this.post('/enterprise/sprint3/fips/decrypt', payload);
  }
  listTenants(): Promise<any> {
    return this.get('/enterprise/sprint3/tenants');
  }
  createTenant(body: Record<string, any>): Promise<any> {
    return this.post('/enterprise/sprint3/tenants', body);
  }
  createTenantApiKey(tenantId: string): Promise<any> {
    return this.post(`/enterprise/sprint3/tenants/${encodeURIComponent(tenantId)}/api-keys`, {});
  }
  revokeTenantApiKey(tenantId: string, apiKey: string): Promise<any> {
    return this.deleteWithBody(`/enterprise/sprint3/tenants/${encodeURIComponent(tenantId)}/api-keys`, { api_key: apiKey });
  }
  enrichAlert(alert: Record<string, any>): Promise<any> {
    return this.post('/enterprise/sprint3/alerts/enrich', { alert });
  }
  addThreatFeed(body: Record<string, any>): Promise<any> {
    return this.post('/enterprise/sprint3/threat-intel/feeds', body);
  }
  updateThreatFeeds(): Promise<any> {
    return this.post('/enterprise/sprint3/threat-intel/feeds/update', {});
  }
  getAllowlist(): Promise<any> {
    return this.get('/allowlist');
  }
  addAllowlistEntry(body: Record<string, any>): Promise<any> {
    return this.post('/allowlist', body);
  }
  deleteAllowlistEntry(index: number): Promise<any> {
    return this.delete(`/allowlist/${index}`);
  }
  getVerificationSummary(): Promise<any> {
    return this.get('/verification/summary');
  }
  verifyCredentials(body: Record<string, any>): Promise<any> {
    return this.post('/verify-credentials', body);
  }
  importDarkWebIndicators(body: Record<string, any>): Promise<any> {
    return this.post('/dark-web/import', body);
  }
  runHistoryScan(body: Record<string, any>): Promise<any> {
    return this.post('/history/scan', body);
  }
  getEvidenceProvenance(findingId: number | string): Promise<any> {
    return this.get(`/evidence/provenance/${encodeURIComponent(String(findingId))}`);
  }
  anchorEvidenceLedger(): Promise<any> {
    return this.post('/evidence/ledger/anchor', {});
  }
  getSbomRepository(repoFullName: string): Promise<any> {
    return this.get(`/sbom/repository/${repoFullName}`);
  }
  runSprint2ChangesRaw(body: Record<string, any>): Promise<any> {
    return this.post('/scans/sprint2/changes', body);
  }

  // -------------------------------------------------------------------------
  // Future-tech security
  // -------------------------------------------------------------------------
  getFutureTechStatus(): Promise<any> {
    return this.get('/futuretech/status');
  }
  runShadowDataScan(records: any[]): Promise<any> {
    return this.post('/futuretech/shadow-data/scan', { records });
  }
  getShadowData(): Promise<any> {
    return this.get('/futuretech/shadow-data');
  }
  analyzeModelTheft(events: any[], thresholds?: Record<string, any>): Promise<any> {
    return this.post('/futuretech/model-theft/analyze', { events, thresholds });
  }
  getModelTheft(): Promise<any> {
    return this.get('/futuretech/model-theft');
  }
  scoreInsiderRisk(subjects: any[]): Promise<any> {
    return this.post('/futuretech/insider-risk/score', { subjects });
  }
  getInsiderRisk(): Promise<any> {
    return this.get('/futuretech/insider-risk');
  }
  scanEgress(body: Record<string, any>): Promise<any> {
    return this.post('/futuretech/egress/scan', body);
  }
  getEgressAlerts(limit = 50): Promise<any> {
    return this.get('/futuretech/egress/alerts', { limit });
  }
  getAbacPolicies(): Promise<any> {
    return this.get('/futuretech/abac/policies');
  }
  addAbacPolicy(body: Record<string, any>): Promise<any> {
    return this.post('/futuretech/abac/policies', body);
  }
  deleteAbacPolicy(policyId: string): Promise<any> {
    return this.delete(`/futuretech/abac/policies/${encodeURIComponent(policyId)}`);
  }
  evaluateAbac(body: Record<string, any>): Promise<any> {
    return this.post('/futuretech/abac/evaluate', body);
  }
  scanQuantumReadiness(files: any[]): Promise<any> {
    return this.post('/futuretech/quantum/scan', { files });
  }
  getQuantumReadiness(): Promise<any> {
    return this.get('/futuretech/quantum');
  }
  assessConfidentialComputing(files: any[], environment: Record<string, any> = {}): Promise<any> {
    return this.post('/futuretech/confidential/assess', { files, environment });
  }
  getConfidentialComputing(): Promise<any> {
    return this.get('/futuretech/confidential');
  }
  validateDataMesh(config: Record<string, any>): Promise<any> {
    return this.post('/futuretech/data-mesh/validate', { config });
  }
  getDataMesh(): Promise<any> {
    return this.get('/futuretech/data-mesh');
  }
  reviewCodeDiff(body: { diff?: string; files?: any[] }): Promise<any> {
    return this.post('/futuretech/code-review', body);
  }
  getCodeReview(): Promise<any> {
    return this.get('/futuretech/code-review');
  }
  planSecretsLifecycle(credentials?: any[]): Promise<any> {
    return this.post('/futuretech/secrets-lifecycle/plan', credentials ? { credentials } : {});
  }
  getSecretsLifecycle(): Promise<any> {
    return this.get('/futuretech/secrets-lifecycle');
  }
  rotateSecret(credentialId: string, provider?: string): Promise<any> {
    return this.post('/futuretech/secrets-lifecycle/rotate', { credential_id: credentialId, provider });
  }
  mapMulticloudFlow(): Promise<any> {
    return this.get('/futuretech/multicloud/flow');
  }
  mapMulticloudFlows(nodes: any[], edges: any[], classification?: Record<string, string>): Promise<any> {
    return this.post('/futuretech/multicloud/flow', { nodes, edges, classification });
  }
}

export const api = new ApiClient();

export const queryKeys = {
  stats: () => ['stats'],
  findings: (params?: any) => ['findings', params],
  finding: (id: string | number) => ['finding', id],
  scans: () => ['scans'],
  scan: (id: string | number) => ['scan', id],
  repositories: () => ['repositories'],
  repository: (id: string | number) => ['repository', id],
  users: () => ['users'],
  compliance: (framework?: string) => ['compliance', framework],
  enterprise: () => ['enterprise'],
  remediation: () => ['remediation'],
  settings: () => ['settings'],
};

export default api;
