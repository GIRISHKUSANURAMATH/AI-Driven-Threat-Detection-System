import { beforeEach, describe, expect, it, vi } from 'vitest'
import { ApiError, onSessionChange, request, setAccessToken } from './client'
import { api } from './endpoints'
import { TOKEN, fakeServer } from '../test/server'

describe('API client', () => {
  beforeEach(() => setAccessToken(null))

  it('sends the access token and parses JSON', async () => {
    const server = fakeServer()
    server.on('GET /auth/me', [200, { id: 1 }])
    setAccessToken('abc')
    await expect(api.me()).resolves.toEqual({ id: 1 })
    expect(server.calls[0]!.headers.get('Authorization')).toBe('Bearer abc')
  })

  it('refreshes once on an expired token and retries the request', async () => {
    const server = fakeServer()
    let attempts = 0
    server.on('GET /dashboard/summary', ({ init }) => {
      attempts += 1
      const auth = new Headers(init.headers).get('Authorization')
      return auth === 'Bearer token-1' ? [200, { ok: true }]
        : [401, { error: { code: 'invalid_token', message: 'expired' } }, { 'WWW-Authenticate': 'Bearer error="invalid_token"' }]
    })
    server.on('POST /auth/refresh', [200, TOKEN])
    setAccessToken('old')
    await expect(request('/dashboard/summary')).resolves.toEqual({ ok: true })
    expect(attempts).toBe(2)
    expect(server.calls.filter((c) => c.path === '/auth/refresh')).toHaveLength(1)
  })

  it('shares one refresh between concurrent requests', async () => {
    const server = fakeServer()
    server.on('GET /a', ({ init }) => new Headers(init.headers).get('Authorization') === 'Bearer token-1'
      ? [200, 1] : [401, { error: { code: 'invalid_token', message: 'x' } }])
    server.on('POST /auth/refresh', [200, TOKEN])
    setAccessToken('old')
    await Promise.all([request('/a'), request('/a'), request('/a')])
    expect(server.calls.filter((c) => c.path === '/auth/refresh')).toHaveLength(1)
  })

  it('reports an ended session when the refresh is refused', async () => {
    const server = fakeServer()
    server.on('GET /a', [401, { error: { code: 'invalid_token', message: 'x' } }])
    server.on('POST /auth/refresh', [401, { error: { code: 'invalid_refresh_token', message: 'x' } }])
    const events: string[] = []
    const stop = onSessionChange((e) => events.push(e))
    setAccessToken('old')
    await expect(request('/a')).rejects.toMatchObject({ status: 401, code: 'invalid_token' })
    expect(events).toEqual(['expired'])
    stop()
  })

  it('does not end the session when a refresh is throttled (429)', async () => {
    const server = fakeServer()
    const events: string[] = []
    const stop = onSessionChange((e) => events.push(e))
    setAccessToken('expired')
    server.on('GET /alerts/7', [401, { error: { code: 'invalid_token', message: 'expired' } }, { 'WWW-Authenticate': 'Bearer error="invalid_token"' }])
    server.on('POST /auth/refresh', [429, { error: { code: 'too_many_requests', message: 'Slow down' } }, { 'Retry-After': '30' }])
    const error = await request('/alerts/7').catch((e: unknown) => e)
    expect(error).toMatchObject({ status: 429, code: 'too_many_requests', retryAfter: 30 })
    expect(events).not.toContain('expired')
    stop()
  })

  it('turns backend errors into ApiError with code, message and Retry-After', async () => {
    const server = fakeServer()
    server.on('POST /alerts/7/actions', [429, { error: { code: 'too_many_requests', message: 'Slow down', request_id: 'r-1' } }, { 'Retry-After': '12' }])
    setAccessToken('t')
    const error = await api.act(7, { action: 'acknowledge', row_version: 1 }).catch((e: unknown) => e)
    expect(error).toBeInstanceOf(ApiError)
    expect(error).toMatchObject({ status: 429, code: 'too_many_requests', message: 'Slow down', requestId: 'r-1', retryAfter: 12 })
  })

  it('reports an unreachable server as network_error', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new TypeError('Failed to fetch') }))
    await expect(api.health()).rejects.toMatchObject({ code: 'network_error', status: 0 })
  })

  it('keeps the readiness body of a 503 answer', async () => {
    const server = fakeServer()
    server.on('GET /health/ready', [503, { status: 'not_ready', database: 'ok', storage: 'refused' }])
    setAccessToken('t')
    await expect(api.readiness()).resolves.toMatchObject({ status: 'not_ready', storage: 'refused' })
  })

  it('signs in with a form body and sends uploads with allow_duplicate before the file', async () => {
    const server = fakeServer()
    server.on('POST /auth/login', [200, TOKEN])
    server.on('POST /detections/runs', [202, { id: 'r' }])
    await api.login('ana', 'secret-pass')
    const login = server.calls[0]!
    expect(login.body).toBeInstanceOf(URLSearchParams)
    expect(String(login.body)).toBe('username=ana&password=secret-pass')
    setAccessToken('t')
    await api.upload(new File(['a,b\n'], 'flows.csv', { type: 'text/csv' }), true)
    const form = server.calls[1]!.body as FormData
    expect([...form.keys()]).toEqual(['allow_duplicate', 'file'])
  })
})
