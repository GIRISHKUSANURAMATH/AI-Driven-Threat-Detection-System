import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { beforeEach, describe, expect, it } from 'vitest'
import { setAccessToken } from './api/client'
import { AppRoutes } from './App'
import { AuthProvider } from './auth/AuthContext'
import { TOKEN, alertFixture, emptySummary, fakeServer, me, type FakeServer } from './test/server'

function renderAt(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <AuthProvider><AppRoutes /></AuthProvider>
    </MemoryRouter>,
  )
}

function signedIn(role: 'viewer' | 'analyst' | 'admin', extra: Record<string, unknown> = {}): FakeServer {
  const server = fakeServer()
  server.on('POST /auth/refresh', [200, TOKEN])
  server.on('GET /auth/me', [200, me(role, extra)])
  server.on('GET /health', [200, { status: 'ok' }])
  return server
}

describe('sign-in', () => {
  beforeEach(() => setAccessToken(null))

  it('shows the sign-in form without a session and signs in', async () => {
    const server = fakeServer()
    server.on('POST /auth/refresh', [401, { error: { code: 'invalid_refresh_token', message: 'no cookie' } }])
    server.on('POST /auth/login', [200, TOKEN])
    server.on('GET /auth/me', [200, me('viewer')])
    server.on('GET /health', [200, { status: 'ok' }])
    server.on('GET /dashboard/summary', [200, emptySummary()])
    renderAt('/')
    const user = userEvent.setup()
    await user.type(await screen.findByLabelText('Username'), 'vic')
    await user.type(screen.getByLabelText('Password'), 'Correct-Horse-Battery-42')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByRole('heading', { name: 'Overview' })).toBeInTheDocument()
    expect(server.calls.find((c) => c.path === '/auth/login')).toBeTruthy()
  })

  it('explains a refused sign-in without saying which part was wrong', async () => {
    const server = fakeServer()
    server.on('POST /auth/refresh', [401, { error: { code: 'invalid_refresh_token', message: 'x' } }])
    server.on('POST /auth/login', [401, { error: { code: 'invalid_credentials', message: 'Incorrect username or password' } }])
    renderAt('/')
    const user = userEvent.setup()
    await user.type(await screen.findByLabelText('Username'), 'vic')
    await user.type(screen.getByLabelText('Password'), 'wrong-password')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('username or password is not correct')
    expect(screen.getByLabelText('Password')).toHaveValue('')
  })

  it('requires a password change before anything else', async () => {
    const server = signedIn('analyst', { must_change_password: true })
    server.on('POST /auth/change-password', [200, TOKEN])
    renderAt('/alerts')
    expect(await screen.findByRole('heading', { name: 'Choose a new password' })).toBeInTheDocument()
    expect(screen.queryByRole('navigation', { name: 'Main' })).not.toBeInTheDocument()
  })

  it('reports an unreachable server on the sign-in page', async () => {
    const server = fakeServer()
    server.on('POST /auth/refresh', [401, { error: { code: 'x', message: 'x' } }])
    globalThis.fetch = (async () => { throw new TypeError('Failed to fetch') }) as typeof fetch
    void server
    renderAt('/')
    expect(await screen.findByText(/server cannot be reached/i)).toBeInTheDocument()
  })
})

describe('roles', () => {
  beforeEach(() => setAccessToken(null))

  it('hides administration and uploads from viewers', async () => {
    const server = signedIn('viewer')
    server.on('GET /detections/runs', [200, { items: [], page: 1, page_size: 25, total: 0 }])
    renderAt('/runs')
    expect(await screen.findByRole('heading', { name: 'Detection runs' })).toBeInTheDocument()
    expect(screen.queryByText('Upload flows (CSV)')).not.toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Audit log' })).not.toBeInTheDocument()
    expect(await screen.findByText('No runs match')).toBeInTheDocument()
  })

  it('shows the signed-in account in the header, never a fixed name', async () => {
    // The header comes from GET /auth/me: whoever signed in, with their role.
    const server = signedIn('admin', { username: 'girish' })
    server.on('GET /dashboard/summary', [200, emptySummary()])
    renderAt('/')
    expect(await screen.findByRole('heading', { name: 'Overview' })).toBeInTheDocument()
    const shown = screen.getAllByText((_, el) => el?.textContent === 'girish · admin')
    expect(shown.length).toBeGreaterThan(0)
    expect(document.body.textContent).not.toMatch(/\bada\b/)
  })

  it('shows administration to admins', async () => {
    const server = signedIn('admin')
    server.on('GET /admin/users', [200, [{ id: 1, username: 'ada', role: 'admin', is_active: true, must_change_password: false, locked_until: null, last_login_at: null, created_at: '2026-11-20T10:00:00' }]])
    renderAt('/admin/users')
    expect(await screen.findByRole('heading', { level: 1, name: 'Accounts' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Audit log' })).toBeInTheDocument()
    expect(await screen.findByRole('cell', { name: 'ada' })).toBeInTheDocument()
  })

  it('refuses admin pages to analysts even by URL', async () => {
    signedIn('analyst')
    renderAt('/admin/audit')
    expect(await screen.findByText('Administrators only')).toBeInTheDocument()
  })
})

describe('dashboard', () => {
  beforeEach(() => setAccessToken(null))

  it('shows real empty states, not invented numbers', async () => {
    const server = signedIn('analyst')
    server.on('GET /dashboard/summary', [200, emptySummary()])
    renderAt('/')
    expect(await screen.findByText('No alerts yet')).toBeInTheDocument()
    expect(screen.getByText('No runs yet')).toBeInTheDocument()
    const open = screen.getByText('Open alerts').closest('div')!
    expect(within(open).getByText('0')).toBeInTheDocument()
  })

  it('shows the figures the summary reports', async () => {
    const server = signedIn('viewer')
    server.on('GET /dashboard/summary', [200, emptySummary({
      flows_scored: 1200, verdicts: { attack: 300, suspicious: 40, benign: 860 }, alerts_open: 5,
      alerts_by_band: { low: 1, medium: 2, high: 2 }, alerts_total: 5,
      recent_runs: [{ id: 'r1', filename: 'week1.csv', status: 'completed', created_at: '2026-11-25T08:00:00', finished_at: null, rows_scored: 1200, attack_count: 300, suspicious_count: 40, benign_count: 860, alert_count: 5, alerts_generated: true, model_version: 'v1' }],
    })])
    renderAt('/')
    expect(await screen.findByRole('link', { name: 'week1.csv' })).toHaveAttribute('href', '/runs/r1')
    const flows = screen.getByText('Flows scored').closest('div')!
    expect(within(flows).getByText('1,200')).toBeInTheDocument()
    expect(screen.getByText('25.0% of scored flows')).toBeInTheDocument()
  })

  it('explains attack verdicts from runs that completed before alerting existed', async () => {
    const server = signedIn('admin')
    server.on('GET /dashboard/summary', [200, emptySummary({
      runs_total: 1, flows_scored: 200, verdicts: { attack: 192, suspicious: 4, benign: 4 },
      runs_without_alerts: 1, attack_verdicts_without_alerts: 192,
      recent_runs: [{ id: 'r0', filename: 'b5-smoke-sample.csv', status: 'completed', created_at: '2026-11-20T15:00:00', finished_at: '2026-11-20T15:09:00', rows_scored: 200, attack_count: 192, suspicious_count: 4, benign_count: 4, alert_count: null, alerts_generated: false, model_version: 'v1' }],
    })])
    renderAt('/')
    const notice = await screen.findByText(/192 of the attack verdicts come from 1 run that completed before alerting existed/)
    expect(within(notice).getByRole('link', { name: 'Detection runs' })).toHaveAttribute('href', '/runs')
    expect(screen.getByText(/from 0 flows scoring ≥ 0.95/)).toBeInTheDocument()
  })

  it('shows no pre-alerting notice when every run has alerts', async () => {
    const server = signedIn('viewer')
    server.on('GET /dashboard/summary', [200, emptySummary({ flows_scored: 10, alert_eligible_flows: 3 })])
    renderAt('/')
    expect(await screen.findByText(/from 3 flows scoring ≥ 0.95/)).toBeInTheDocument()
    expect(screen.queryByText(/completed before alerting existed/)).not.toBeInTheDocument()
  })

  it('offers a retry when the summary cannot be loaded', async () => {
    const server = signedIn('viewer')
    server.on('GET /dashboard/summary', [503, { error: { code: 'database_busy', message: 'The database is busy.' } }])
    renderAt('/')
    expect(await screen.findByRole('alert')).toHaveTextContent('The database is busy.')
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument()
  })
})

describe('alert workflow', () => {
  beforeEach(() => setAccessToken(null))

  function alertServer(role: 'viewer' | 'analyst', alert = alertFixture()) {
    const server = signedIn(role)
    server.on('GET /alerts/7', [200, alert])
    server.on('GET /alerts/7/events', [200, { alert_id: 7, items: [] }])
    server.on('GET /alerts/7/members', [200, { alert_id: 7, items: [], next_after_score: null, next_after_row: null }])
    server.on('GET /users/assignable', [200, [{ id: 2, username: 'ana', role: 'analyst' }]])
    return server
  }

  it('acknowledges with the alert version and reloads', async () => {
    const server = alertServer('analyst')
    server.on('POST /alerts/7/actions', [200, { changed: true, alert: alertFixture({ status: 'investigating', row_version: 2 }) }])
    renderAt('/alerts/7')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Acknowledge' }))
    const action = server.calls.find((c) => c.method === 'POST' && c.path === '/alerts/7/actions')!
    expect(action.body).toEqual({ action: 'acknowledge', row_version: 1 })
    expect(await screen.findByText('Done: acknowledge.')).toBeInTheDocument()
    // The event cap is a limit, not a count of missing events.
    expect(screen.getByRole('heading', { name: /^History \(\d+ events?; at most 200 per alert\)$/ })).toBeInTheDocument()
  })

  it('explains a version conflict and saves nothing', async () => {
    const server = alertServer('analyst')
    server.on('POST /alerts/7/actions', [409, { error: { code: 'alert_version_conflict', message: 'stale' } }])
    renderAt('/alerts/7')
    const user = userEvent.setup()
    await user.selectOptions(await screen.findByLabelText('Resolve as'), 'false_positive')
    await user.click(screen.getByRole('button', { name: 'Resolve' }))
    expect(await screen.findByText(/Someone else changed this alert/)).toBeInTheDocument()
    const action = server.calls.find((c) => c.path === '/alerts/7/actions')!
    expect(action.body).toEqual({ action: 'resolve', disposition: 'false_positive', row_version: 1 })
  })

  it('assigns to an active analyst and limits notes to 2,000 characters', async () => {
    const server = alertServer('analyst')
    server.on('POST /alerts/7/actions', ({ body }) => [200, { changed: true, alert: alertFixture({ assignee_id: (body as { assignee_id?: number }).assignee_id ?? null, row_version: 2 }) }])
    renderAt('/alerts/7')
    const user = userEvent.setup()
    await screen.findByRole('option', { name: 'ana (analyst)' })
    await user.selectOptions(screen.getByLabelText('Assign to'), '2')
    await user.click(screen.getByRole('button', { name: 'Assign' }))
    await waitFor(() => expect(server.calls.some((c) => c.path === '/alerts/7/actions')).toBe(true))
    expect(server.calls.find((c) => c.path === '/alerts/7/actions')!.body).toEqual({ action: 'assign', assignee_id: 2, row_version: 1 })
    expect(screen.getByLabelText('Add a note')).toHaveAttribute('maxLength', '2000')
  })

  it('offers only Reopen for a resolved alert', async () => {
    alertServer('analyst', alertFixture({ status: 'resolved', disposition: 'benign' }))
    renderAt('/alerts/7')
    expect(await screen.findByRole('button', { name: 'Reopen' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Acknowledge' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Resolve' })).not.toBeInTheDocument()
  })

  it('lists member flows by score and pages them with the keyset cursor', async () => {
    const server = alertServer('viewer', alertFixture({ member_count: 3 }))
    const member = (row: number, score: number) => ({
      row_number: row, flow_id: null, verdict: 'attack', predicted_category: 'Exploits', category_reliability: 'normal',
      attack_score: score, category_confidence: 0.9, anomaly_percentile: 50, is_anomalous: false, notes: null,
      proto: 'tcp', service: 'http', state: 'FIN', dur: 0.1, spkts: 1, dpkts: 1, sbytes: 1, dbytes: 1,
      ground_truth_category: null, ground_truth_label: null,
    })
    server.on('GET /alerts/7/members', ({ url }) => url.searchParams.get('after_row') === null
      ? [200, { alert_id: 7, items: [member(4, 0.9995), member(9, 0.995)], next_after_score: 0.995, next_after_row: 9 }]
      : [200, { alert_id: 7, items: [member(2, 0.991)], next_after_score: null, next_after_row: null }])
    renderAt('/alerts/7')
    const user = userEvent.setup()
    const card = (await screen.findByText('Member flows (highest score first)')).closest('section')!
    await within(card).findByText('0.9995')
    await user.click(within(card).getByRole('button', { name: 'Load more' }))
    await within(card).findByText('0.9910')
    expect(server.calls.filter((c) => c.path === '/alerts/7/members')).toHaveLength(2)
    expect(within(card).getAllByRole('row')).toHaveLength(4) // header + 3 flows
    expect(within(card).queryByRole('button', { name: 'Load more' })).not.toBeInTheDocument()
  })

  it('names the assignee from the history, also for viewers, and says who was assigned', async () => {
    const server = alertServer('viewer', alertFixture({ assignee_id: 5, row_version: 3, event_count: 2, status: 'investigating' }))
    server.on('GET /alerts/7/events', [200, { alert_id: 7, items: [
      { seq: 1, actor_id: 2, actor_username: 'ana', action: 'acknowledge', from_status: 'new', to_status: 'investigating', assignee_id: null, assignee_username: null, disposition: null, note: null, row_version: 2, occurred_at: '2026-11-25T09:05:00Z' },
      { seq: 2, actor_id: 2, actor_username: 'ana', action: 'assign', from_status: 'investigating', to_status: 'investigating', assignee_id: 5, assignee_username: 'bob', disposition: null, note: '<b>not bold</b>', row_version: 3, occurred_at: '2026-11-25T09:06:00Z' },
    ] }])
    renderAt('/alerts/7')
    const history = (await screen.findByRole('heading', { name: /^History \(2 events/ })).closest('section')!
    expect(await within(history).findByText(/assign to bob/)).toBeInTheDocument()
    expect(within(history).getByText(/new → investigating/)).toBeInTheDocument()
    expect(within(history).getByText('<b>not bold</b>')).toBeInTheDocument() // text, not markup
    expect(history.querySelector('b')).toBeNull()
    const assignee = screen.getByText('Assignee').nextElementSibling!
    expect(assignee).toHaveTextContent('bob')
  })

  it('sends a trimmed note and shows the 200-event limit refusal', async () => {
    const server = alertServer('analyst', alertFixture({ event_count: 200, row_version: 201 }))
    server.on('POST /alerts/7/actions', [409, { error: { code: 'alert_event_limit', message: 'This alert already has 200 events; no more changes can be recorded for it.' } }])
    renderAt('/alerts/7')
    const user = userEvent.setup()
    const note = await screen.findByLabelText('Add a note')
    await user.type(note, '   ')
    expect(screen.getByRole('button', { name: 'Add note' })).toBeDisabled()
    await user.type(note, 'checked the pcap  ')
    await user.click(screen.getByRole('button', { name: 'Add note' }))
    expect(await screen.findByText(/already has 200 events/)).toBeInTheDocument()
    const action = server.calls.find((c) => c.path === '/alerts/7/actions')!
    expect(action.body).toEqual({ action: 'note', note: 'checked the pcap', row_version: 201 })
  })

  it('gives viewers no workflow actions', async () => {
    alertServer('viewer')
    renderAt('/alerts/7')
    expect(await screen.findByText('Viewers can read alerts; analysts work them.')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Acknowledge' })).not.toBeInTheDocument()
  })
})

describe('model page', () => {
  beforeEach(() => setAccessToken(null))

  function modelServer(fpr: number, source: string) {
    const server = signedIn('viewer')
    server.on('GET /models', [200, { active_version: 'v1', model: { status: 'ready', version: 'v1', problem: null, message: null },
      items: [{ version: 'v1', metadata_status: 'ok', created_at_utc: null, selected_model: 'xgboost', data_source: source, test_macro_f1: 0.5262, is_active: true, is_loaded: true }] }])
    server.on('GET /models/v1', [200, {
      summary: { version: 'v1', metadata_status: 'ok', created_at_utc: null, selected_model: 'xgboost', data_source: source, test_macro_f1: 0.5262, is_active: true, is_loaded: true },
      details: { selection_rule: null, attack_threshold: 0.5, anomaly_threshold_percentile: 99, class_names: [], input_features: [], model_input_column_count: null, features_dropped_by_selection: [], excluded_features: [], training_rows: {} },
      evaluation: { source: 'Offline evaluation.', reliability_rule: 'rule', validation_macro_f1: null, test_macro_f1: 0.5262, test_accuracy: 0.7188,
        test_binary_at_threshold: { threshold: 0.5, precision: 0.8, recall: 0.9806, false_positive_rate: fpr, false_negative_rate: 0.02, f1: 0.8883, accuracy: null, roc_auc: 0.9817 },
        categories: {}, test_categories: {}, test_confusion_matrix: null },
    }])
  }

  it('states the data source and the measured false-positive rate from the API', async () => {
    modelServer(0.2783, 'UNSW-NB15')
    renderAt('/model')
    expect(await screen.findByText(/data source: UNSW-NB15/)).toBeInTheDocument()
    expect(screen.getByText(/flags 27.8% of normal test flows as attacks/)).toBeInTheDocument()
    expect(screen.getByText('27.83%')).toBeInTheDocument()
    expect(screen.getByText('52.62%')).toBeInTheDocument()
  })

  it('makes no false-positive claim the metrics do not support', async () => {
    modelServer(0.01, 'synthetic')
    renderAt('/model')
    expect(await screen.findByText(/data source: synthetic/)).toBeInTheDocument()
    expect(screen.queryByText(/of normal test flows as attacks/)).not.toBeInTheDocument()
  })
})

describe('alert list', () => {
  beforeEach(() => setAccessToken(null))

  it('sends every filter to the API and pages with before_id', async () => {
    const server = signedIn('analyst')
    const queries: Record<string, string>[] = []
    server.on('GET /alerts', ({ url }) => {
      queries.push(Object.fromEntries(url.searchParams))
      return url.searchParams.get('before_id') === null
        ? [200, { items: [alertFixture({ id: 9 }), alertFixture({ id: 8 })], next_before_id: 8 }]
        : [200, { items: [alertFixture({ id: 3 })], next_before_id: null }]
    })
    const run = '11111111-2222-3333-4444-555555555555'
    renderAt(`/alerts?run_id=${run}`)
    const user = userEvent.setup()
    await screen.findByRole('link', { name: '#9' })
    expect(queries[0]).toEqual({ status: 'open', run_id: run, limit: '50' })
    expect(screen.getByLabelText('Run')).toHaveValue(run)
    await user.selectOptions(screen.getByLabelText('Status'), 'resolved')
    await user.selectOptions(screen.getByLabelText('Severity band'), 'low')
    await user.selectOptions(screen.getByLabelText('Assignee'), 'unassigned')
    const filtered = { status: 'resolved', band: 'low', assignee: 'unassigned', run_id: run, limit: '50' }
    await waitFor(() => expect(queries[queries.length - 1]).toEqual(filtered))
    await screen.findByRole('link', { name: '#9' })
    await user.click(screen.getByRole('button', { name: 'Load more' }))
    await screen.findByRole('link', { name: '#3' })
    expect(queries[queries.length - 1]).toEqual({ ...filtered, before_id: '8' })
    expect(screen.queryByRole('button', { name: 'Load more' })).not.toBeInTheDocument()
    await user.selectOptions(screen.getByLabelText('Status'), 'all')
    await waitFor(() => expect(queries[queries.length - 1]).toEqual({ band: 'low', assignee: 'unassigned', run_id: run, limit: '50' }))
  })

  it('shows Open by default and an empty state when nothing matches', async () => {
    const server = signedIn('viewer')
    server.on('GET /alerts', [200, { items: [], next_before_id: null }])
    renderAt('/alerts')
    expect(await screen.findByText('No alerts match these filters')).toBeInTheDocument()
    expect(screen.getByLabelText('Status')).toHaveValue('open')
    expect(server.calls.some((c) => c.path === '/alerts')).toBe(true)
  })

  it('explains a refused filter instead of crashing', async () => {
    const server = signedIn('viewer')
    server.on('GET /alerts', [422, { error: { code: 'validation_error', message: 'The request is not valid.' } }])
    renderAt('/alerts?status=bogus')
    expect(await screen.findByRole('alert')).toHaveTextContent('The request is not valid.')
  })
})

describe('accounts page', () => {
  beforeEach(() => setAccessToken(null))

  it('marks locked and inactive accounts, with zone-suffixed UTC times', async () => {
    const server = signedIn('admin')
    const later = new Date(Date.now() + 3_600_000).toISOString().replace(/\.\d+Z$/, 'Z')
    const earlier = new Date(Date.now() - 3_600_000).toISOString().replace(/\.\d+Z$/, 'Z')
    const account = (id: number, username: string, extra: Record<string, unknown>) => ({
      id, username, role: 'analyst', is_active: true, must_change_password: false, failed_login_count: 0,
      locked_until: null, last_login_at: null, password_changed_at: null, created_at: '2026-11-20T10:00:00Z',
      updated_at: '2026-11-20T10:00:00Z', ...extra,
    })
    server.on('GET /admin/users', [200, [
      account(4, 'lok', { locked_until: later }), account(5, 'was', { locked_until: earlier }),
      account(6, 'old', { is_active: false }),
    ]])
    renderAt('/admin/users')
    const row = async (name: string) => (await screen.findByRole('cell', { name })).closest('tr')!
    expect(within(await row('lok')).getByText('locked')).toBeInTheDocument()
    expect(within(await row('was')).queryByText('locked')).not.toBeInTheDocument()
    expect(within(await row('old')).getByText('inactive')).toBeInTheDocument()
  })
})

describe('session refresh throttled', () => {
  beforeEach(() => setAccessToken(null))

  it('says the session has not ended instead of silently showing sign-in', async () => {
    const server = fakeServer()
    server.on('POST /auth/refresh', [429, { error: { code: 'too_many_requests', message: 'Too many requests.' } }, { 'Retry-After': '20' }])
    server.on('GET /health', [200, { status: 'ok' }])
    renderAt('/alerts')
    expect(await screen.findByText(/If you were signed in, your session has not ended: wait about 20 seconds, then reload the page/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Sign in' })).toBeInTheDocument()
  })
})

describe('system page', () => {
  beforeEach(() => setAccessToken(null))

  it('says the backup command needs the server stopped', async () => {
    const server = signedIn('admin')
    server.on('GET /health/ready', [200, { status: 'ready', database: 'ok', model: { status: 'ready', version: 'v1', message: null },
      storage: 'ok', storage_blocked: [], storage_pending: [], alert_policy: 'ok', model_checks: [] }])
    renderAt('/admin/system')
    const item = (await screen.findByText('scripts\\backup_db.ps1')).closest('li')!
    expect(item).toHaveTextContent('(server stopped)')
    expect(item).not.toHaveTextContent(/online/i)
  })
})
