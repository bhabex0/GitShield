import type {
  Alert,
  AnomalyRule,
  Config,
  DashboardStats,
  PaginatedResponse,
  WebhookEvent,
} from '@/types';

const API_BASE = (import.meta.env.VITE_API_BASE as string | undefined) || '/api';

type QueryParams = Record<string, string | number | boolean | undefined | null>;

function buildQuery(params?: QueryParams): string {
  if (!params) return '';
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === '') continue;
    search.set(key, String(value));
  }
  const qs = search.toString();
  return qs ? `?${qs}` : '';
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${API_BASE}${path}`, {
      ...init,
      headers: {
        ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
        ...(init?.headers || {}),
      },
    });
  } catch {
    throw new Error('API unreachable');
  }

  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const data = await res.json();
      if (data?.detail) detail = typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail);
    } catch {
      // ignore non-JSON error bodies
    }
    throw new Error(detail);
  }

  if (res.status === 204) return undefined as T;
  const text = await res.text();
  if (!text) return undefined as T;
  return JSON.parse(text) as T;
}

const jsonBody = (value: unknown) => JSON.stringify(value);

export const api = {
  // Events
  getEvents: (params?: {
    page?: number;
    page_size?: number;
    action?: string;
    actor?: string;
    severity?: string;
    search?: string;
    from?: string;
    to?: string;
  }) => request<PaginatedResponse<WebhookEvent>>(`/events${buildQuery(params)}`),

  getEvent: (id: string) => request<WebhookEvent>(`/events/${encodeURIComponent(id)}`),

  // Alerts
  getAlerts: (params?: {
    page?: number;
    page_size?: number;
    severity?: string;
    acknowledged?: boolean | string;
    search?: string;
    from?: string;
    to?: string;
  }) => request<PaginatedResponse<Alert>>(`/alerts${buildQuery(params)}`),

  getAlert: (id: string) => request<Alert>(`/alerts/${encodeURIComponent(id)}`),

  acknowledgeAlert: (id: string, user: string) =>
    request<Alert>(`/alerts/${encodeURIComponent(id)}/acknowledge`, {
      method: 'POST',
      body: jsonBody({ user }),
    }),

  // Rules
  getRules: () => request<AnomalyRule[]>('/rules'),

  getRule: (name: string) => request<AnomalyRule>(`/rules/${encodeURIComponent(name)}`),

  createRule: (rule: AnomalyRule) =>
    request<AnomalyRule>('/rules', { method: 'POST', body: jsonBody(rule) }),

  updateRule: (name: string, rule: Partial<AnomalyRule>) =>
    request<AnomalyRule>(`/rules/${encodeURIComponent(name)}`, {
      method: 'PUT',
      body: jsonBody(rule),
    }),

  deleteRule: (name: string) =>
    request<{ success: boolean }>(`/rules/${encodeURIComponent(name)}`, { method: 'DELETE' }),

  // Config
  getConfig: () => request<Config>('/config'),

  updateConfig: (config: Partial<Config> & Record<string, unknown>) =>
    request<Config>('/config', { method: 'PUT', body: jsonBody(config) }),

  // Stats
  getStats: (hours = 24) => request<DashboardStats>(`/stats${buildQuery({ hours })}`),

  // Health
  health: () => request<{ status: string; version: string }>('/health'),

  // Integration / webhook test
  testWebhook: (payload: { type?: string } & Record<string, unknown>) =>
    request<{ success: boolean; type?: string; detail?: string; alerts_generated?: number }>('/test-webhook', {
      method: 'POST',
      body: jsonBody(payload),
    }),
};

export default api;
