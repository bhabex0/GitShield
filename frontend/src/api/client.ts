import axios, { AxiosInstance, AxiosError, InternalAxiosRequestConfig } from 'axios';
import { toast } from 'react-hot-toast';
import { ApiError, PaginatedResponse } from '../types';

const API_BASE_URL = import.meta.env.VITE_API_URL || '/api';

class ApiClient {
  private client: AxiosInstance;
  private token: string | null = null;

  constructor() {
    this.client = axios.create({
      baseURL: API_BASE_URL,
      headers: {
        'Content-Type': 'application/json',
      },
      timeout: 30000,
    });

    this.client.interceptors.request.use(
      (config: InternalAxiosRequestConfig) => {
        if (this.token) {
          config.headers.Authorization = `Bearer ${this.token}`;
        }
        return config;
      },
      (error) => Promise.reject(error)
    );

    this.client.interceptors.response.use(
      (response) => response,
      (error: AxiosError) => {
        if (error.response?.status === 401) {
          this.clearToken();
          window.location.href = '/login';
        }
        return Promise.reject(error);
      }
    );
  }

  setToken(token: string | null) {
    this.token = token;
    if (token) {
      localStorage.setItem('auth_token', token);
    } else {
      localStorage.removeItem('auth_token');
    }
  }

  getToken(): string | null {
    if (!this.token) {
      this.token = localStorage.getItem('auth_token');
    }
    return this.token;
  }

  clearToken() {
    this.token = null;
    localStorage.removeItem('auth_token');
  }

  isAuthenticated(): boolean {
    return !!this.getToken();
  }

  private handleError(error: AxiosError): never {
    const apiError: ApiError = {
      code: error.response?.data?.code || 'UNKNOWN_ERROR',
      message: error.response?.data?.message || error.message,
      details: error.response?.data?.details,
    };
    toast.error(apiError.message);
    throw apiError;
  }

  async get<T>(url: string, params?: Record<string, any>): Promise<T> {
    try {
      const response = await this.client.get<T>(url, { params });
      return response.data;
    } catch (error) {
      this.handleError(error as AxiosError);
    }
  }

  async post<T>(url: string, data?: any): Promise<T> {
    try {
      const response = await this.client.post<T>(url, data);
      return response.data;
    } catch (error) {
      this.handleError(error as AxiosError);
    }
  }

  async put<T>(url: string, data?: any): Promise<T> {
    try {
      const response = await this.client.put<T>(url, data);
      return response.data;
    } catch (error) {
      this.handleError(error as AxiosError);
    }
  }

  async patch<T>(url: string, data?: any): Promise<T> {
    try {
      const response = await this.client.patch<T>(url, data);
      return response.data;
    } catch (error) {
      this.handleError(error as AxiosError);
    }
  }

  async delete<T>(url: string): Promise<T> {
    try {
      const response = await this.client.delete<T>(url);
      return response.data;
    } catch (error) {
      this.handleError(error as AxiosError);
    }
  }

  // Health & Version
  async getHealth(): Promise<any> {
    return this.get('/health');
  }

  async getHealthDetailed(): Promise<any> {
    return this.get('/health/detailed');
  }

  async getVersion(): Promise<any> {
    return this.get('/version');
  }

  // Auth
  async login(username: string, password: string): Promise<{ token: string; user: any }> {
    const response = await this.post<{ token: string; user: any }>('/auth/login', { username, password });
    this.setToken(response.token);
    return response;
  }

  async logout(): Promise<void> {
    await this.post('/auth/logout', {});
    this.clearToken();
  }

  async getCurrentUser(): Promise<any> {
    return this.get('/auth/me');
  }

  // Findings
  async getFindings(params?: {
    page?: number;
    limit?: number;
    severity?: string[];
    category?: string[];
    status?: string[];
    repo?: string;
    scanner?: string;
    start_date?: string;
    end_date?: string;
    search?: string;
  }): Promise<any> {
    return this.get('/findings', params);
  }

  async getFinding(id: string): Promise<any> {
    return this.get(`/findings/${id}`);
  }

  async updateFinding(id: string, data: any): Promise<any> {
    return this.patch(`/findings/${id}`, data);
  }

  async bulkUpdateFindings(ids: string[], data: any): Promise<any> {
    return this.post('/findings/bulk', { ids, data });
  }

  async getFindingStats(): Promise<any> {
    return this.get('/findings/stats');
  }

  // Scans
  async getScans(params?: { page?: number; limit?: number }): Promise<any> {
    return this.get('/scans', params);
  }

  async getScan(id: string): Promise<any> {
    return this.get(`/scans/${id}`);
  }

  async triggerScan(config: any): Promise<any> {
    return this.post('/scans', config);
  }

  async getScanProgress(scanId: string): Promise<any> {
    return this.get(`/scans/${scanId}/progress`);
  }

  // Sprint 1: Cloud & Infrastructure Scans
  async triggerCloudScan(config: any): Promise<any> {
    return this.post('/scans/cloud', config);
  }

  async getCloudScanHistory(params?: { page?: number; limit?: number }): Promise<any> {
    return this.get('/scans/cloud', params);
  }

  async triggerSprint1Scan(config: any): Promise<any> {
    return this.post('/scans/sprint1', config);
  }

  async getSprint1History(params?: { page?: number; limit?: number }): Promise<any> {
    return this.get('/scans/sprint1', params);
  }

  // Sprint 2: Advanced Detection
  async triggerSprint2Scan(config: any): Promise<any> {
    return this.post('/scans/sprint2', config);
  }

  async getSprint2History(params?: { page?: number; limit?: number }): Promise<any> {
    return this.get('/scans/sprint2', params);
  }

  async triggerDastScan(config: any): Promise<any> {
    return this.post('/scans/dast', config);
  }

  async getDastToolsStatus(): Promise<any> {
    return this.get('/scans/dast/tools/status');
  }

  async triggerSprint2ChangesScan(config: any): Promise<any> {
    return this.post('/scans/sprint2/changes', config);
  }

  // Sprint 2: Policy & GitOps
  async evaluatePolicy(policyName: string, input: any): Promise<any> {
    return this.post('/policy/evaluate', { policy_name: policyName, input });
  }

  async evaluateAllPolicies(input: any): Promise<any> {
    return this.post('/policy/evaluate', { input });
  }

  async syncArgoCD(appName: string, wait: boolean = true): Promise<any> {
    return this.post('/argocd/sync', { app_name: appName, wait });
  }

  async getArgoCDStatus(appName: string): Promise<any> {
    return this.get(`/argocd/status/${appName}`);
  }

  async getApiVersions(): Promise<any> {
    return this.get('/api/versions');
  }

  async scheduleReport(config: any): Promise<any> {
    return this.post('/reports/schedule', config);
  }

  async listReports(): Promise<any> {
    return this.get('/reports');
  }

  async deleteReport(reportId: string): Promise<any> {
    return this.delete(`/reports/${reportId}`);
  }

  // Sprint 3: Enterprise Hardening
  async enableFIPS(): Promise<any> {
    return this.post('/fips/enable', {});
  }

  async fipsHash(data: string, algorithm?: string): Promise<any> {
    return this.post('/fips/hash', { data, algorithm });
  }

  async fipsEncrypt(data: string, key: string): Promise<any> {
    return this.post('/fips/encrypt', { plaintext: data, key });
  }

  async fipsDecrypt(ciphertext: string, key: string, nonce: string, tag: string): Promise<any> {
    return this.post('/fips/decrypt', { ciphertext, key, nonce, tag });
  }

  async createTenant(config: any): Promise<any> {
    return this.post('/tenants', config);
  }

  async listTenants(): Promise<any> {
    return this.get('/tenants');
  }

  async getTenant(tenantId: string): Promise<any> {
    return this.get(`/tenants/${tenantId}`);
  }

  async generateTenantApiKey(tenantId: string): Promise<any> {
    return this.post(`/tenants/${tenantId}/api-keys`, {});
  }

  async revokeTenantApiKey(tenantId: string, apiKey: string): Promise<any> {
    return this.delete(`/tenants/${tenantId}/api-keys`, { data: { api_key: apiKey } });
  }

  async enrichAlert(alert: any): Promise<any> {
    return this.post('/alerts/enrich', { alert });
  }

  async addThreatFeed(config: any): Promise<any> {
    return this.post('/threat-intel/feeds', config);
  }

  async updateThreatFeeds(): Promise<any> {
    return this.post('/threat-intel/feeds/update', {});
  }

  // Compliance
  async getComplianceReport(framework: string, periodDays?: number): Promise<any> {
    return this.get(`/compliance/report`, { params: { framework, period_days: periodDays || 90 } });
  }

  async getComplianceDashboard(framework?: string): Promise<any> {
    return this.get('/compliance/dashboard', { params: { framework } });
  }

  async assessControl(controlId: string): Promise<any> {
    return this.post(`/compliance/assess/${controlId}`, {});
  }

  async assessAllControls(framework?: string): Promise<any> {
    return this.post('/compliance/assess-all', { framework });
  }

  async exportComplianceReport(reportId: string, format: string): Promise<any> {
    return this.get(`/compliance/reports/${reportId}/export`, { params: { format } });
  }

  // Supply Chain
  async scanSupplyChain(dependencies: any[]): Promise<any> {
    return this.post('/supply-chain/scan', { dependencies });
  }

  async verifyProvenance(provenance: any): Promise<any> {
    return this.post('/supply-chain/verify-provenance', provenance);
  }

  async createVEXStatement(data: any): Promise<any> {
    return this.post('/supply-chain/vex', data);
  }

  async signSBOM(sbom: any): Promise<any> {
    return this.post('/supply-chain/sbom/sign', sbom);
  }

  async verifySBOM(sbom: any, signature: string): Promise<any> {
    return this.post('/supply-chain/sbom/verify', { sbom, signature });
  }

  async generateProvenance(buildInfo: any): Promise<any> {
    return this.post('/supply-chain/provenance', buildInfo);
  }

  async getSupplyChainReport(): Promise<any> {
    return this.get('/supply-chain/report');
  }

  // LLM Security
  async analyzeLLMInteraction(interaction: any): Promise<any> {
    return this.post('/llm-security/analyze', interaction);
  }

  async registerSystemPrompt(prompt: string): Promise<any> {
    return this.post('/llm-security/system-prompts', { prompt });
  }

  async addTrainingData(data: string): Promise<any> {
    return this.post('/llm-security/training-data', { data });
  }

  async getLLMSecurityFindings(params?: { severity?: string; threat_type?: string; limit?: number }): Promise<any> {
    return this.get('/llm-security/findings', { params });
  }

  async getLLMSecurityStats(): Promise<any> {
    return this.get('/llm-security/stats');
  }

  // Attack Paths
  async getAttackPaths(maxPaths?: number): Promise<any> {
    return this.get('/attack-paths', { params: { max_paths: maxPaths || 10 } });
  }

  async buildAttackGraph(cloudData: any, k8sData: any): Promise<any> {
    return this.post('/attack-paths/build', { cloud_data: cloudData, k8s_data: k8sData });
  }

  async findAttackPaths(entryPoints: string[], crownJewels: string[], maxDepth?: number): Promise<any> {
    return this.post('/attack-paths/find', { entry_points: entryPoints, crown_jewels: crownJewels, max_depth: maxDepth });
  }

  // ASPM
  async getASPM_Dashboard(): Promise<any> {
    return this.get('/aspm/dashboard');
  }

  async getASPMFindings(filters?: any): Promise<any> {
    return this.get('/aspm/findings', { params: filters });
  }

  async getASPMAsset(assetId: string): Promise<any> {
    return this.get(`/aspm/assets/${assetId}`);
  }

  async getASPMApplication(appId: string): Promise<any> {
    return this.get(`/aspm/applications/${appId}`);
  }

  async getASPMRiskProfile(entityType: string, entityId: string): Promise<any> {
    return this.get(`/aspm/risk-profile/${entityType}/${entityId}`);
  }

  // Remediation
  async createRemediationPlan(finding: any): Promise<any> {
    return this.post('/remediation/plan', finding);
  }

  async executeRemediation(actionId: string): Promise<any> {
    return this.post(`/remediation/execute/${actionId}`, {});
  }

  async rollbackRemediation(actionId: string): Promise<any> {
    return this.post(`/remediation/rollback/${actionId}`, {});
  }

  async getRemediationActions(status?: string): Promise<any> {
    return this.get('/remediation/actions', { params: { status } });
  }

  // Enterprise Orchestrator
  async runEnterpriseScan(config: any): Promise<any> {
    return this.post('/enterprise/scan', config);
  }

  async getEnterpriseDashboard(): Promise<any> {
    return this.get('/enterprise/dashboard');
  }

  // HA/DR
  async getHAStatus(): Promise<any> {
    return this.get('/ha/status');
  }

  async getHAHealth(): Promise<any> {
    return this.get('/ha/health');
  }

  async triggerFailover(replicaPath: string): Promise<any> {
    return this.post('/ha/failover', { replica_path: replicaPath });
  }

  async triggerBackup(config: any): Promise<any> {
    return this.post('/ha/backup', config);
  }

  async listBackups(jobId?: string): Promise<any> {
    return this.get('/ha/backups', { params: { job_id: jobId } });
  }

  async scheduleBackup(config: any): Promise<any> {
    return this.post('/ha/backup/schedule', config);
  }

  async triggerReplicationSync(): Promise<any> {
    return this.post('/ha/replication/sync', {});
  }

  async getReplicationLag(): Promise<any> {
    return this.get('/ha/replication/lag');
  }

  // DAST
  async triggerDastScan(config: any): Promise<any> {
    return this.post('/dast/scan', config);
  }

  async getDastToolsStatus(): Promise<any> {
    return this.get('/dast/tools/status');
  }

  // Policy
  async evaluatePolicy(policyName: string, input: any): Promise<any> {
    return this.post('/policy/evaluate', { policy_name: policyName, input });
  }

  async evaluateAllPolicies(input: any): Promise<any> {
    return this.post('/policy/evaluate', { input });
  }

  async syncArgoCD(appName: string, wait: boolean = true): Promise<any> {
    return this.post('/argocd/sync', { app_name: appName, wait });
  }

  async getArgoCDStatus(appName: string): Promise<any> {
    return this.get(`/argocd/status/${appName}`);
  }

  async getApiVersions(): Promise<any> {
    return this.get('/api/versions');
  }

  async scheduleReport(config: any): Promise<any> {
    return this.post('/reports/schedule', config);
  }

  async listReports(): Promise<any> {
    return this.get('/reports');
  }

  async deleteReport(reportId: string): Promise<any> {
    return this.delete(`/reports/${reportId}`);
  }
}

export const api = new ApiClient();

// WebSocket connection for real-time updates
export class WebSocketClient {
  private ws: WebSocket | null = null;
  private url: string;
  private reconnectAttempts = 0;
  private maxReconnectAttempts = 5;
  private reconnectDelay = 1000;
  private listeners: Map<string, Set<(data: any) => void>> = new Map();
  private reconnectTimeout: NodeJS.Timeout | null = null;

  constructor() {
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    this.url = `${protocol}//${window.location.host}/ws`;
  }

  connect(token?: string) {
    if (this.ws?.readyState === WebSocket.OPEN) return;

    const url = token ? `${this.url}?token=${token}` : this.url;
    this.ws = new WebSocket(url);

    this.ws.onopen = () => {
      console.log('WebSocket connected');
      this.reconnectAttempts = 0;
    };

    this.ws.onmessage = (event) => {
      try {
        const message = JSON.parse(event.data);
        this.emit(message.type, message.payload);
      } catch (error) {
        console.error('Failed to parse WS message:', error);
      }
    };

    this.ws.onclose = () => {
      console.log('WebSocket disconnected');
      this.scheduleReconnect();
    };

    this.ws.onerror = (error) => {
      console.error('WebSocket error:', error);
    };
  }

  disconnect() {
    if (this.reconnectTimeout) {
      clearTimeout(this.reconnectTimeout);
    }
    if (this.ws) {
      this.ws.close();
      this.ws = null;
    }
  }

  private scheduleReconnect() {
    if (this.reconnectAttempts >= this.maxReconnectAttempts) {
      console.log('Max reconnect attempts reached');
      return;
    }

    this.reconnectTimeout = setTimeout(() => {
      this.reconnectAttempts++;
      console.log(`Reconnecting... (attempt ${this.reconnectAttempts})`);
      this.connect();
    }, this.reconnectDelay * this.reconnectAttempts);
  }

  on(event: string, callback: (data: any) => void) {
    if (!this.listeners.has(event)) {
      this.listeners.set(event, new Set());
    }
    this.listeners.get(event)!.add(callback);
  }

  off(event: string, callback: (data: any) => void) {
    this.listeners.get(event)?.delete(callback);
  }

  private emit(event: string, data: any) {
    this.listeners.get(event)?.forEach(callback => callback(data));
  }

  send(type: string, payload: any) {
    if (this.ws?.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify({ type, payload }));
    }
  }
}

export const ws = new WebSocketClient();

// React Query helpers
export const queryKeys = {
  findings: (params?: any) => ['findings', params],
  finding: (id: string) => ['finding', id],
  scans: (params?: any) => ['scans', params],
  scan: (id: string) => ['scan', id],
  stats: () => ['stats'],
  scans: (params?: any) => ['scans', params],
  scan: (id: string) => ['scan', id],
  stats: () => ['stats'],
  repositories: () => ['repositories'],
  repository: (id: string) => ['repository', id],
  users: () => ['users'],
  user: (id: string) => ['user', id],
  teams: () => ['teams'],
  team: (id: string) => ['team', id],
  alerts: (params?: any) => ['alerts', params],
  compliance: (framework?: string) => ['compliance', framework],
  complianceReport: (id: string) => ['compliance', 'report', id],
  supplyChain: () => ['supply-chain'],
  llmSecurity: () => ['llm-security'],
  attackPaths: () => ['attack-paths'],
  aspm: () => ['aspm'],
  remediation: () => ['remediation'],
  enterprise: () => ['enterprise'],
  ha: () => ['ha'],
  dast: () => ['dast'],
  policy: () => ['policy'],
  remediation: () => ['remediation'],
};

export default api;