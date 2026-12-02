import type { StatsData, Alert, NetworkEvent, ModelsStatus, ComparativeEvaluation } from './types';

const API_BASE = typeof window !== 'undefined'
  ? `${window.location.origin}/api/v1`
  : 'http://localhost:8001/api/v1';

let authToken: string | null = localStorage.getItem('ids_token');

export const setAuthToken = (token: string) => {
  authToken = token;
  localStorage.setItem('ids_token', token);
};

export const getAuthToken = () => authToken;

const authHeaders = () => {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (authToken) {
    headers['Authorization'] = `Bearer ${authToken}`;
  }
  return headers;
};

export const fetchStats = async (): Promise<StatsData> => {
  const res = await fetch(`${API_BASE}/stats`);
  if (!res.ok) throw new Error('Failed to fetch statistics');
  return res.json();
};

export const fetchAlerts = async (params: {
  skip?: number;
  limit?: number;
  severity?: string;
  status?: string;
  search?: string;
}): Promise<{ total: number; alerts: Alert[] }> => {
  const query = new URLSearchParams();
  if (params.skip !== undefined) query.set('skip', String(params.skip));
  if (params.limit !== undefined) query.set('limit', String(params.limit));
  if (params.severity) query.set('severity', params.severity);
  if (params.status) query.set('status', params.status);
  if (params.search) query.set('search', params.search);

  const res = await fetch(`${API_BASE}/alerts?${query.toString()}`);
  if (!res.ok) throw new Error('Failed to fetch alerts');
  return res.json();
};

export const updateAlertStatus = async (
  alertId: number,
  status?: string,
  analystNotes?: string
): Promise<Alert> => {
  const res = await fetch(`${API_BASE}/alerts/${alertId}`, {
    method: 'PATCH',
    headers: authHeaders(),
    body: JSON.stringify({ status, analyst_notes: analystNotes })
  });
  if (!res.ok) throw new Error('Failed to update alert');
  return res.json();
};

export const fetchEvents = async (params: {
  skip?: number;
  limit?: number;
  only_anomalies?: boolean;
  protocol?: string;
  ip_query?: string;
}): Promise<{ total: number; events: NetworkEvent[] }> => {
  const query = new URLSearchParams();
  if (params.skip !== undefined) query.set('skip', String(params.skip));
  if (params.limit !== undefined) query.set('limit', String(params.limit));
  if (params.only_anomalies) query.set('only_anomalies', 'true');
  if (params.protocol) query.set('protocol', params.protocol);
  if (params.ip_query) query.set('ip_query', params.ip_query);

  const res = await fetch(`${API_BASE}/events?${query.toString()}`);
  if (!res.ok) throw new Error('Failed to fetch events');
  return res.json();
};

export const fetchModelsStatus = async (): Promise<ModelsStatus> => {
  const res = await fetch(`${API_BASE}/models/status`);
  if (!res.ok) throw new Error('Failed to fetch model status');
  return res.json();
};

export const activateModel = async (modelType: string): Promise<any> => {
  const res = await fetch(`${API_BASE}/models/${modelType}/activate`, {
    method: 'POST',
    headers: authHeaders()
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || 'Failed to activate model');
  }
  return res.json();
};

export const startReplay = async (speed: number = 2.0, maxEvents: number = 300): Promise<any> => {
  const res = await fetch(`${API_BASE}/replay/start`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ speed, max_events: maxEvents })
  });
  return res.json();
};

export const stopReplay = async (): Promise<any> => {
  const res = await fetch(`${API_BASE}/replay/stop`, {
    method: 'POST'
  });
  return res.json();
};

export const runBenchmarkEvaluation = async (): Promise<ComparativeEvaluation> => {
  const res = await fetch(`${API_BASE}/evaluations/run`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ calibration_quantile: 0.95 })
  });
  if (!res.ok) throw new Error('Failed to run benchmark evaluation');
  return res.json();
};

export const loginAdmin = async (password: string = 'admin_secure_pass_ids_2026') => {
  const res = await fetch(`${API_BASE}/auth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'admin', password })
  });
  if (!res.ok) throw new Error('Authentication failed');
  const data = await res.json();
  setAuthToken(data.access_token);
  return data;
};
