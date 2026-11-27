import { useCallback, useEffect, useRef, useState } from 'react'
import { ApiError } from '../api/client'

export interface ApiState<T> {
  data: T | null
  error: ApiError | null
  loading: boolean
  reload: () => void
}

function asApiError(reason: unknown, fallback: string): ApiError {
  return reason instanceof ApiError ? reason
    : new ApiError(0, 'client_error', reason instanceof Error ? reason.message : fallback)
}

/** Load data with ``load``; it re-runs when ``key`` changes or reload() is called.
 * The previous data stays visible while the next request runs; a response that
 * arrives after a newer request started is ignored. */
export function useApi<T>(load: () => Promise<T>, key: string): ApiState<T> {
  const [tick, setTick] = useState(0)
  const request = `${key}#${tick}`
  const [state, setState] = useState<{ request: string | null; data: T | null; error: ApiError | null }>(
    { request: null, data: null, error: null })
  const loader = useRef(load)
  useEffect(() => {
    loader.current = load
  })

  useEffect(() => {
    let current = true
    loader.current().then(
      (data) => { if (current) setState({ request, data, error: null }) },
      (reason: unknown) => {
        if (current) setState((s) => ({ request, data: s.data, error: asApiError(reason, 'Unexpected error') }))
      },
    )
    return () => { current = false }
  }, [request])

  const reload = useCallback(() => setTick((t) => t + 1), [])
  return { data: state.data, error: state.error, loading: state.request !== request, reload }
}

export interface KeysetState<T> {
  items: T[]
  error: ApiError | null
  loading: boolean
  hasMore: boolean
  loadMore: () => void
  reload: () => void
}

/** A list read page by page with a keyset cursor (``next`` from the previous page). */
export function useKeyset<T, C>(
  fetchPage: (cursor: C | null) => Promise<{ items: T[]; next: C | null }>,
  key: string,
): KeysetState<T> {
  const [tick, setTick] = useState(0)
  const request = `${key}#${tick}`
  const [state, setState] = useState<{
    request: string | null; items: T[]; next: C | null; error: ApiError | null; more: boolean
  }>({ request: null, items: [], next: null, error: null, more: false })
  const fetcher = useRef(fetchPage)
  useEffect(() => {
    fetcher.current = fetchPage
  })

  useEffect(() => {
    let current = true
    fetcher.current(null).then(
      (page) => { if (current) setState({ request, items: page.items, next: page.next, error: null, more: false }) },
      (reason: unknown) => {
        if (current) setState({ request, items: [], next: null, error: asApiError(reason, 'Failed to load'), more: false })
      },
    )
    return () => { current = false }
  }, [request])

  const loadMore = useCallback(() => {
    if (state.next === null || state.more) return
    const cursor = state.next
    setState((s) => ({ ...s, more: true }))
    fetcher.current(cursor).then(
      (page) => setState((s) => (s.request === request
        ? { ...s, items: [...s.items, ...page.items], next: page.next, error: null, more: false } : s)),
      (reason: unknown) => setState((s) => ({ ...s, error: asApiError(reason, 'Failed to load'), more: false })),
    )
  }, [state.next, state.more, request])

  const reload = useCallback(() => setTick((t) => t + 1), [])
  const stale = state.request !== request
  return {
    items: stale ? [] : state.items,
    error: stale ? null : state.error,
    loading: stale || state.more,
    hasMore: !stale && state.next !== null,
    loadMore,
    reload,
  }
}
