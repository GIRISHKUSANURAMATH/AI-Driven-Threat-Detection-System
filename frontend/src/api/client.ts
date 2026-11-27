// HTTP client for the backend API (same origin).
//
// * The access token lives only in memory (never in localStorage), so a script that
//   reads storage cannot steal it; it is lost on reload and restored from the refresh
//   cookie (HttpOnly, SameSite=Strict, path /api/v1/auth).
// * On a 401 invalid_token, the client refreshes once (one shared refresh for
//   concurrent requests) and retries the request; if that fails the session has ended.
// * Every failure becomes an ApiError with the backend's error code and message; a
//   network failure becomes ApiError('network_error').

import type { ApiErrorBody, TokenResponse } from './types'

export const API_BASE = '/api/v1'

export class ApiError extends Error {
  readonly status: number
  readonly code: string
  readonly requestId: string | null
  readonly retryAfter: number | null
  readonly details: unknown

  constructor(status: number, code: string, message: string, options: {
    requestId?: string | null
    retryAfter?: number | null
    details?: unknown
  } = {}) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
    this.requestId = options.requestId ?? null
    this.retryAfter = options.retryAfter ?? null
    this.details = options.details
  }
}

type SessionListener = (event: 'expired' | 'refreshed', token?: TokenResponse) => void

let accessToken: string | null = null
let refreshing: Promise<TokenResponse | null> | null = null
const listeners = new Set<SessionListener>()

export function setAccessToken(token: string | null): void {
  accessToken = token
}

export function hasAccessToken(): boolean {
  return accessToken !== null
}

export function onSessionChange(listener: SessionListener): () => void {
  listeners.add(listener)
  return () => listeners.delete(listener)
}

async function errorFrom(response: Response): Promise<ApiError> {
  let code = `http_${response.status}`
  let message = response.statusText || 'The request failed.'
  let requestId: string | null = response.headers.get('x-request-id')
  let details: unknown
  try {
    const body = (await response.json()) as Partial<ApiErrorBody>
    if (body && body.error) {
      code = body.error.code || code
      message = body.error.message || message
      requestId = body.error.request_id ?? requestId
      details = body.error.details
    }
  } catch {
    // not JSON (for example a proxy page): keep the status text
  }
  const retry = Number(response.headers.get('retry-after'))
  return new ApiError(response.status, code, message, {
    requestId,
    retryAfter: Number.isFinite(retry) && retry > 0 ? retry : null,
    details,
  })
}

async function send(path: string, init: RequestInit, withToken: boolean): Promise<Response> {
  const headers = new Headers(init.headers)
  headers.set('Accept', headers.get('Accept') ?? 'application/json')
  if (withToken && accessToken) headers.set('Authorization', `Bearer ${accessToken}`)
  try {
    return await fetch(`${API_BASE}${path}`, { ...init, headers, credentials: 'same-origin' })
  } catch {
    throw new ApiError(0, 'network_error', 'The server cannot be reached. Is it running?')
  }
}

/** POST /auth/refresh with the cookie. Shared by concurrent callers.
 * Resolves to null when the session has ended. Throws ``network_error`` when the server
 * cannot be reached, and the server's 429 ``ApiError`` when refreshes are throttled:
 * the session has not ended then, so callers must not treat it as signed out. */
export function refreshSession(): Promise<TokenResponse | null> {
  if (!refreshing) {
    refreshing = (async () => {
      try {
        const response = await send('/auth/refresh', { method: 'POST' }, false)
        if (response.status === 429) throw await errorFrom(response)
        if (!response.ok) {
          accessToken = null
          return null
        }
        const token = (await response.json()) as TokenResponse
        accessToken = token.access_token
        listeners.forEach((l) => l('refreshed', token))
        return token
      } catch (error) {
        if (error instanceof ApiError && (error.code === 'network_error' || error.status === 429)) throw error
        accessToken = null
        return null
      } finally {
        refreshing = null
      }
    })()
  }
  return refreshing
}

export interface RequestOptions {
  method?: 'GET' | 'POST'
  body?: unknown
  form?: FormData
  /** An application/x-www-form-urlencoded body (the OAuth2 password sign-in). */
  urlencoded?: URLSearchParams
  query?: Record<string, string | number | boolean | null | undefined>
  signal?: AbortSignal
  /** Do not try a refresh on 401 (sign-in itself). */
  anonymous?: boolean
  /** Non-2xx statuses whose body is a normal response (readiness answers 503). */
  accept?: number[]
}

function withQuery(path: string, query: RequestOptions['query']): string {
  if (!query) return path
  const params = new URLSearchParams()
  for (const [key, value] of Object.entries(query)) {
    if (value !== null && value !== undefined && value !== '') params.set(key, String(value))
  }
  const text = params.toString()
  return text ? `${path}?${text}` : path
}

export async function requestRaw(path: string, options: RequestOptions = {}): Promise<Response> {
  const init: RequestInit = { method: options.method ?? 'GET', signal: options.signal }
  if (options.form) {
    init.body = options.form
  } else if (options.urlencoded) {
    init.body = options.urlencoded
    init.headers = { 'Content-Type': 'application/x-www-form-urlencoded' }
  } else if (options.body !== undefined) {
    init.body = JSON.stringify(options.body)
    init.headers = { 'Content-Type': 'application/json' }
  }
  const url = withQuery(path, options.query)
  let response = await send(url, init, !options.anonymous)
  if (response.status === 401 && !options.anonymous) {
    const code = response.headers.get('www-authenticate') ?? ''
    if (accessToken !== null || code.includes('invalid_token')) {
      const renewed = await refreshSession()
      if (renewed) {
        response = await send(url, init, true)
      } else {
        listeners.forEach((l) => l('expired'))
      }
    } else {
      listeners.forEach((l) => l('expired'))
    }
  }
  if (!response.ok && !options.accept?.includes(response.status)) throw await errorFrom(response)
  return response
}

export async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const response = await requestRaw(path, options)
  if (response.status === 204) return undefined as T
  return (await response.json()) as T
}
