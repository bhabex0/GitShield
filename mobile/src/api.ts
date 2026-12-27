import { ClientSettings, normalizeApiBaseUrl } from './settings';

export type Finding = {
  id: string | number;
  finding_fingerprint?: string | null;
  severity?: string | null;
  rule_id?: string | null;
  rule_name?: string | null;
  category?: string | null;
  file_path?: string | null;
  file_url?: string | null;
  commit_sha?: string | null;
  file_hash_sha256?: string | null;
  evidence_redacted?: string | null;
  match_count?: number | null;
  first_seen_at?: string | null;
  last_seen_at?: string | null;
  status?: string | null;
  risk_score?: number | null;
  company_user_id?: string | null;
  github_username?: string | null;
  repo_full_name?: string | null;
};

export type FindingsPage = {
  items?: Finding[];
  findings?: Finding[];
  total?: number;
  page?: number;
  per_page?: number;
  total_pages?: number;
};

export type TriageStatus = 'triaged' | 'false_positive' | 'remediated';

export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : 'An unexpected error occurred.';
}

async function readJson(response: Response): Promise<unknown> {
  const text = await response.text();
  if (!text) return null;
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new Error(`The server returned invalid JSON (HTTP ${response.status}).`);
  }
}

function responseError(status: number, body: unknown): Error {
  let detail = '';
  if (body && typeof body === 'object' && 'detail' in body) {
    const value = (body as { detail?: unknown }).detail;
    if (typeof value === 'string') detail = value;
  }
  return new Error(detail || `Request failed with HTTP ${status}.`);
}

async function request<T>(
  path: string,
  settings: ClientSettings,
  init: RequestInit = {},
): Promise<T> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 15000);
  const headers: Record<string, string> = {
    Accept: 'application/json',
    ...(init.headers as Record<string, string> | undefined),
  };
  if (settings.token) {
    headers.Authorization = `Bearer ${settings.token}`;
  }

  try {
    const response = await fetch(`${normalizeApiBaseUrl(settings.apiBaseUrl)}${path}`, {
      ...init,
      headers,
      signal: controller.signal,
    });
    const body = await readJson(response);
    if (!response.ok) throw responseError(response.status, body);
    return body as T;
  } catch (error) {
    if (error instanceof Error && error.name === 'AbortError') {
      throw new Error('The request timed out. Check the dashboard URL and your connection.');
    }
    throw error;
  } finally {
    clearTimeout(timeout);
  }
}

export async function fetchFindings(settings: ClientSettings, page: number = 1, perPage: number = 50): Promise<FindingsPage> {
  const result = await request<FindingsPage>(`/api/findings?page=${page}&per_page=${perPage}`, settings);
  if (!Array.isArray(result.items) && !Array.isArray(result.findings)) {
    throw new Error('The findings response did not contain an items array.');
  }
  return result;
}

export async function triageFinding(
  id: Finding['id'],
  status: TriageStatus,
  settings: ClientSettings,
): Promise<string> {
  const result = await request<{ new_status?: unknown }>(
    `/api/findings/${encodeURIComponent(String(id))}/triage`,
    settings,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status }),
    },
  );
  return typeof result.new_status === 'string' ? result.new_status : status;
}
