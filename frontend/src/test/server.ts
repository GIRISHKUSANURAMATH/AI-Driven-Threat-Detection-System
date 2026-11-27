// A small fake of the backend for tests: routes "METHOD /path" to handlers that
// return [status, body]. Every request is recorded.
import { vi } from 'vitest'

export type Handler = (request: { url: URL; init: RequestInit; body: unknown }) =>
  [number, unknown] | [number, unknown, Record<string, string>]

export interface FakeServer {
  calls: { method: string; path: string; body: unknown; headers: Headers }[]
  on: (route: string, handler: Handler | [number, unknown] | [number, unknown, Record<string, string>]) => void
}

export function fakeServer(): FakeServer {
  const routes = new Map<string, Handler>()
  const calls: FakeServer['calls'] = []
  vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const url = new URL(String(input), 'http://127.0.0.1:8000')
    const method = (init.method ?? 'GET').toUpperCase()
    const path = url.pathname.replace(/^\/api\/v1/, '')
    let body: unknown = init.body
    if (typeof init.body === 'string') {
      try { body = JSON.parse(init.body) } catch { body = init.body }
    }
    calls.push({ method, path, body, headers: new Headers(init.headers) })
    const handler = routes.get(`${method} ${path}`)
    if (!handler) {
      return new Response(JSON.stringify({ error: { code: 'not_found', message: `no fake for ${method} ${path}` } }), { status: 404 })
    }
    const [status, payload, headers] = handler({ url, init, body })
    return new Response(status === 204 ? null : JSON.stringify(payload), {
      status, headers: { 'Content-Type': 'application/json', ...(headers ?? {}) },
    })
  }))
  return {
    calls,
    on: (route, handler) => { routes.set(route, Array.isArray(handler) ? () => handler : handler) },
  }
}

export const TOKEN = { access_token: 'token-1', token_type: 'bearer', expires_in: 900, must_change_password: false }

export function me(role: 'viewer' | 'analyst' | 'admin', extra: Record<string, unknown> = {}) {
  return {
    id: role === 'admin' ? 1 : role === 'analyst' ? 2 : 3, username: role === 'admin' ? 'ada' : role === 'analyst' ? 'ana' : 'vic',
    role, must_change_password: false, last_login_at: null, password_changed_at: null,
    created_at: '2026-11-20T10:00:00', ...extra,
  }
}

export function emptySummary(overrides: Record<string, unknown> = {}) {
  return {
    generated_at: '2026-11-25T10:00:00', runs_total: 0, runs_by_status: {}, flows_scored: 0,
    verdicts: { attack: 0, suspicious: 0, benign: 0 }, alerts_total: 0,
    runs_without_alerts: 0, attack_verdicts_without_alerts: 0, alert_eligible_flows: 0,
    alert_min_score: 0.95,
    alerts_by_band: { low: 0, medium: 0, high: 0 },
    alerts_by_status: { new: 0, investigating: 0, resolved: 0 }, alerts_open: 0,
    alerts_open_assigned_to_me: 0, alerts_high_volume: 0, alert_categories: {},
    timeline: [], recent_runs: [], ...overrides,
  }
}

export function alertFixture(overrides: Record<string, unknown> = {}) {
  return {
    id: 7, run_id: '11111111-2222-3333-4444-555555555555', policy_id: 1, rank: 1, band: 'high',
    is_overflow: false, verdict: 'attack', predicted_category: 'Exploits', proto: 'tcp',
    service: 'http', state: 'FIN', member_count: 12, max_score: 0.9995, min_score: 0.991,
    top_row_number: 4, high_volume: false, status: 'new', disposition: null, assignee_id: null,
    row_version: 1, event_count: 0, created_at: '2026-11-25T09:00:00', updated_at: '2026-11-25T09:00:00',
    ...overrides,
  }
}
