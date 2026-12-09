import type {
  AnalyticsSummary,
  DocumentForensicsResult,
  JobAnalysisResult,
  MessageScamResult,
  MLModelMetrics,
  NetworkGraph,
  RecruiterVerifyResult,
  TokenResponse,
  UserProfile,
} from '../types';

const API_BASE = '/api/v1';

export function getStoredToken(): string | null {
  return localStorage.getItem('fg_token');
}

export function setStoredToken(token: string | null): void {
  if (token) {
    localStorage.setItem('fg_token', token);
  } else {
    localStorage.removeItem('fg_token');
  }
}

async function apiRequest<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(init.headers);
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  if (!(init.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const response = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers,
  });

  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try {
      const errBody = await response.json();
      message = errBody?.error?.message || errBody?.detail || message;
    } catch {
      // ignore non-json error bodies
    }
    throw new Error(message);
  }

  return (await response.json()) as T;
}

export const apiClient = {
  register: (payload: { email: string; full_name: string; password: string; role?: string }) =>
    apiRequest<TokenResponse>('/auth/register', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  login: (payload: { email: string; password: string }) =>
    apiRequest<TokenResponse>('/auth/login', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  me: () => apiRequest<UserProfile>('/auth/me'),

  getAnalytics: () => apiRequest<AnalyticsSummary>('/admin/analytics'),

  getHealth: () =>
    apiRequest<{
      status: string;
      service: string;
      version: string;
      database_connected: boolean;
      task_worker_mode: string;
      active_ml_models: number;
    }>('/admin/health'),

  analyzeJob: (payload: Record<string, unknown>) =>
    apiRequest<JobAnalysisResult>('/jobs/analyze', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  listJobs: (riskFilter = '', search = '') => {
    const params = new URLSearchParams();
    if (riskFilter) params.set('risk_label', riskFilter);
    if (search) params.set('search', search);
    const qs = params.toString();
    return apiRequest<Array<Record<string, unknown>>>(`/jobs${qs ? `?${qs}` : ''}`);
  },

  protectResume: (resumeText: string) =>
    apiRequest<{ redacted_text: string; redaction_counts: Record<string, number>; safety_recommendation: string }>(
      '/jobs/resume/protect',
      {
        method: 'POST',
        body: JSON.stringify({ resume_text: resumeText }),
      }
    ),

  analyzeDocument: (file: File, category: string, claimedCompany: string) => {
    const form = new FormData();
    form.append('file', file);
    form.append('document_category', category);
    if (claimedCompany) form.append('claimed_company', claimedCompany);
    return apiRequest<DocumentForensicsResult>('/documents/analyze', {
      method: 'POST',
      body: form,
    });
  },

  listDocuments: () => apiRequest<Array<Record<string, unknown>>>('/documents'),

  verifyRecruiter: (payload: Record<string, unknown>) =>
    apiRequest<RecruiterVerifyResult>('/recruiters/verify', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  listRecruiters: () => apiRequest<Array<Record<string, unknown>>>('/recruiters'),

  analyzeMessage: (payload: {
    channel: string;
    sender?: string;
    subject?: string;
    content: string;
  }) =>
    apiRequest<MessageScamResult>('/communications/analyze', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  submitReport: (payload: Record<string, unknown>) =>
    apiRequest<Record<string, unknown>>('/reports', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  listReports: () => apiRequest<Array<Record<string, unknown>>>('/reports'),

  getNetworkGraph: () => apiRequest<NetworkGraph>('/reports/network'),

  listCases: () => apiRequest<Array<Record<string, unknown>>>('/reports/cases'),

  updateCase: (caseId: number, payload: { status: string; findings?: string }) =>
    apiRequest<Record<string, unknown>>(`/reports/cases/${caseId}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  listModels: () => apiRequest<MLModelMetrics[]>('/ml/models'),

  trainModels: () =>
    apiRequest<MLModelMetrics[]>('/ml/train', {
      method: 'POST',
      body: JSON.stringify({ dataset_name: 'fakeguard_recruitment_corpus_v1', test_size: 0.2 }),
    }),

  activateModel: (modelId: number) =>
    apiRequest<MLModelMetrics>(`/ml/models/${modelId}/activate`, { method: 'POST' }),

  listDatasets: () => apiRequest<Array<Record<string, unknown>>>('/ml/datasets'),

  listNotifications: () => apiRequest<Array<Record<string, unknown>>>('/notifications'),

  markNotificationRead: (id: number) =>
    apiRequest<{ id: number; is_read: boolean }>(`/notifications/${id}/read`, { method: 'PATCH' }),

  listAuditLogs: () => apiRequest<Array<Record<string, unknown>>>('/admin/audit-logs'),
};
