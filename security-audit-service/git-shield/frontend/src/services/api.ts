import type {
  WebhookEvent,
  Alert,
  AnomalyRule,
  Config,
  DashboardStats,
  PaginatedResponse,
} from '@/types';

const API_BASE = '/api';

async function request<T>(endpoint: string, options?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${endpoint}`, {
    headers: { 'Content-Type': 'application/json', ...options?.headers },
    ...options,
  });

  if (!res.ok) {
    const err = await res.json().catch(() => ({ error: res.statusText }));
    throw new Error(err.error || `HTTP ${res.status}`);
  }

  if (res.status === 204) return undefined as T;
  return res.json();
}

export const api = {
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
    const search = new URLSearchParams(params as Record<string, string>).toString();
    return request<PaginatedResponse<WebhookEvent>>(`/events?${search}`);
  },

  getEvent: (id: string) => request<WebhookEvent>(`/events/${id}`),

  // Alerts
  getAlerts: (params?: {
    page?: number;
    page_size?: number;
    severity?: string;
    acknowledged?: boolean;
    from?: string;
    to?: string;
  }) => {
    const search = new URLSearchParams(params as Record<string, string>).toString();
    return request<PaginatedResponse<Alert>>(`/alerts?${search}`);
  },

  getAlert: (id: string) => request<Alert>(`/alerts/${id}`),

  acknowledgeAlert: (id: string, user: string) =>
    request<Alert>(`/alerts/${id}/acknowledge`, {
      method: 'POST',
      body: JSON.stringify({ user }),
    }),

  // Rules
  getRules: () => request<AnomalyRule[]>('/rules'),

  getRule: (name: string) => request<AnomalyRule>(`/rules/${name}`),

  createRule: (rule: Omit<AnomalyRule, 'name'> & { name: string }) =>
    request<AnomalyRule>('/rules', {
      method: 'POST',
      body: JSON.stringify(rule),
    }),

  updateRule: (name: string, rule: Partial<AnomalyRule>) =>
    request<AnomalyRule>(`/rules/${name}`, {
      method: 'PATCH',
      body: JSON.stringify(rule),
    }),

  deleteRule: (name: string) => request<void>(`/rules/${name}`, { method: 'DELETE' }),

  // Config
  getConfig: () => request<Config>('/config'),

  updateConfig: (config: Partial<Config>) =>
    request<Config>('/config', {
      method: 'PATCH',
      body: JSON.stringify(config),
    }),

  // Stats
  getStats: (hours = 24) =>
    request<DashboardStats>(`/stats?hours=${hours}`),

  // Health
  health: () => request<{ status: string; version: string }>('/health'),

  // Webhook test
  testWebhook: (payload: unknown) =>
    request<{ success: boolean; alerts_generated: number }>('/webhook/test', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
};