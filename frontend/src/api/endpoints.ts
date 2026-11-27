import { request, requestRaw } from './client'
import type {
  Account, ActionRequest, ActionResult, Alert, AlertEvent, AlertPage, AssignableUser,
  AuditPage, FlowRecord, Me, MemberPage, ModelDetail, ModelList, Page, Readiness, Run,
  RunAlerts, Summary, TokenResponse,
} from './types'

export const api = {
  health: () => request<{ status: 'ok' }>('/health', { anonymous: true }),
  login: (username: string, password: string) =>
    request<TokenResponse>('/auth/login', {
      method: 'POST', anonymous: true, urlencoded: new URLSearchParams({ username, password }),
    }),
  logout: () => request<void>('/auth/logout', { method: 'POST' }),
  me: () => request<Me>('/auth/me'),
  changePassword: (current_password: string, new_password: string) =>
    request<TokenResponse>('/auth/change-password', {
      method: 'POST', body: { current_password, new_password },
    }),
  readiness: () => request<Readiness>('/health/ready', { accept: [503] }),
  summary: () => request<Summary>('/dashboard/summary'),
  runs: (query: Record<string, string | number | boolean | undefined>) =>
    request<Page<Run>>('/detections/runs', { query }),
  run: (id: string) => request<Run>(`/detections/runs/${encodeURIComponent(id)}`),
  records: (id: string, query: Record<string, string | number | boolean | undefined>) =>
    request<Page<FlowRecord>>(`/detections/runs/${encodeURIComponent(id)}/records`, { query }),
  upload: (file: File, allowDuplicate: boolean) => {
    const form = new FormData()
    // allow_duplicate must come before the file (the upload stream reads fields in order)
    if (allowDuplicate) form.append('allow_duplicate', 'true')
    form.append('file', file, file.name)
    return request<Run>('/detections/runs', { method: 'POST', form })
  },
  exportCsv: (id: string) => requestRaw(`/detections/runs/${encodeURIComponent(id)}/export.csv`),
  runAlerts: (id: string) => request<RunAlerts>(`/detections/runs/${encodeURIComponent(id)}/alerts`),
  alerts: (query: Record<string, string | number | undefined>) =>
    request<AlertPage>('/alerts', { query }),
  alert: (id: number) => request<Alert>(`/alerts/${id}`),
  members: (id: number, query: Record<string, string | number | undefined>) =>
    request<MemberPage>(`/alerts/${id}/members`, { query }),
  events: (id: number) => request<{ alert_id: number; items: AlertEvent[] }>(`/alerts/${id}/events`),
  act: (id: number, body: ActionRequest) =>
    request<ActionResult>(`/alerts/${id}/actions`, { method: 'POST', body }),
  assignable: () => request<AssignableUser[]>('/users/assignable'),
  models: () => request<ModelList>('/models'),
  model: (version: string) => request<ModelDetail>(`/models/${encodeURIComponent(version)}`),
  audit: (query: Record<string, string | number | undefined>) =>
    request<AuditPage>('/admin/audit', { query }),
  accounts: () => request<Account[]>('/admin/users'),
}
