import { useEffect, useRef, useState, type FormEvent } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { ApiError } from '../api/client'
import { api } from '../api/endpoints'
import type { RunStatus } from '../api/types'
import { hasRole, useAuth } from '../auth/AuthContext'
import { Card, EmptyState, ErrorState, Notice, PageHeader, Pager, Spinner, StatusBadge, Tag, errorText } from '../components/ui'
import { formatBytes, formatDateTime, formatNumber } from '../lib/format'
import { useApi } from '../lib/useApi'

const PAGE_SIZE = 25
const STATUSES: RunStatus[] = ['pending', 'running', 'completed', 'failed']

function UploadCard({ onUploaded }: { onUploaded: () => void }) {
  const input = useRef<HTMLInputElement>(null)
  const [file, setFile] = useState<File | null>(null)
  const [allowDuplicate, setAllowDuplicate] = useState(false)
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState<{ tone: 'ok' | 'error'; text: string; runId?: string } | null>(null)

  async function submit(event: FormEvent) {
    event.preventDefault()
    if (!file) return
    setBusy(true)
    setResult(null)
    try {
      const run = await api.upload(file, allowDuplicate)
      setResult({ tone: 'ok', text: `Accepted: ${run.rows_received.toLocaleString()} rows queued for scoring.`, runId: run.id })
      setFile(null)
      if (input.current) input.current.value = ''
      onUploaded()
    } catch (reason) {
      const text = reason instanceof ApiError
        ? (reason.code === 'duplicate_upload'
          ? `${reason.message} Tick "Upload again" to score the same file a second time.`
          : errorText(reason))
        : 'The upload failed.'
      setResult({ tone: 'error', text })
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card title="Upload flows (CSV)">
      <form onSubmit={submit} className="space-y-3">
        <p className="text-sm text-slate-400">
          A CSV in the UNSW-NB15 flow format (the 42 feature columns; label columns optional). The
          file is validated, then scored in the background; refused rows are counted, not stored.
        </p>
        <div className="flex flex-wrap items-center gap-3">
          <label htmlFor="upload-file" className="sr-only">CSV file</label>
          <input ref={input} id="upload-file" type="file" accept=".csv,text/csv"
            className="text-sm text-slate-300 file:mr-3 file:rounded-md file:border-0 file:bg-slate-700 file:px-3 file:py-1.5 file:text-slate-100"
            onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={allowDuplicate} onChange={(e) => setAllowDuplicate(e.target.checked)} />
            Upload again if this file was already scored
          </label>
          <button type="submit" className="btn-primary" disabled={!file || busy}>{busy ? 'Uploading…' : 'Upload and score'}</button>
        </div>
        {file && <p className="text-xs text-slate-400">{file.name} · {formatBytes(file.size)}</p>}
        {result && (
          <Notice tone={result.tone}>
            {result.text} {result.runId && <Link className="link" to={`/runs/${result.runId}`}>Open the run</Link>}
          </Notice>
        )}
      </form>
    </Card>
  )
}

export function RunsPage() {
  const { user } = useAuth()
  const [params, setParams] = useSearchParams()
  const page = Math.max(1, Number(params.get('page') ?? 1) || 1)
  const status = (params.get('status') ?? '') as RunStatus | ''
  const query = { page, page_size: PAGE_SIZE, status: status || undefined }
  const { data, error, loading, reload } = useApi(() => api.runs(query), JSON.stringify(query))

  // Poll while a run is still being scored.
  const busy = data?.items.some((r) => r.status === 'pending' || r.status === 'running') ?? false
  useEffect(() => {
    if (!busy) return
    const timer = window.setInterval(reload, 3000)
    return () => window.clearInterval(timer)
  }, [busy, reload])

  const set = (changes: Record<string, string | null>) => {
    const next = new URLSearchParams(params)
    for (const [k, v] of Object.entries(changes)) {
      if (v === null || v === '') next.delete(k)
      else next.set(k, v)
    }
    setParams(next)
  }

  return (
    <>
      <PageHeader title="Detection runs" subtitle="Each upload is scored once and kept with its results file." />
      {hasRole(user, 'analyst') && <div className="mb-4"><UploadCard onUploaded={reload} /></div>}
      <Card
        title="History"
        actions={
          <>
            <label htmlFor="run-status" className="sr-only">Status</label>
            <select id="run-status" className="input w-40" value={status}
              onChange={(e) => set({ status: e.target.value, page: null })}>
              <option value="">All statuses</option>
              {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
            <button type="button" className="btn-secondary" onClick={reload}>Refresh</button>
          </>
        }
      >
        {loading && !data && <Spinner />}
        {error && <ErrorState error={error} onRetry={reload} />}
        {data && data.items.length === 0 && <EmptyState title="No runs match" />}
        {data && data.items.length > 0 && (
          <>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>File</th><th>Status</th><th className="text-right">Rows</th><th className="text-right">Rejected</th>
                    <th className="text-right">Attack</th><th className="text-right">Suspicious</th><th className="text-right">Alerts</th>
                    <th>Model</th><th>Created</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((r) => (
                    <tr key={r.id}>
                      <td className="max-w-56 truncate"><Link className="link" to={`/runs/${r.id}`} title={r.filename}>{r.filename}</Link></td>
                      <td><StatusBadge status={r.status} />{r.error_code && <span className="ml-2 text-xs text-red-300">{r.error_code}</span>}</td>
                      <td className="text-right tabular-nums">{formatNumber(r.rows_scored)}</td>
                      <td className="text-right tabular-nums">{formatNumber(r.rows_rejected)}</td>
                      <td className="text-right tabular-nums">{formatNumber(r.attack_count)}</td>
                      <td className="text-right tabular-nums">{formatNumber(r.suspicious_count)}</td>
                      <td className="text-right tabular-nums">
                        {r.alerts_generated ? formatNumber(r.alert_count)
                          : r.status === 'completed' ? <Tag title="Completed before alerts existed; not backfilled">none</Tag> : '—'}
                      </td>
                      <td className="font-mono text-xs">{r.model_version}</td>
                      <td className="whitespace-nowrap">{formatDateTime(r.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pager page={data.page} pageSize={data.page_size} total={data.total} onPage={(p) => set({ page: String(p) })} />
          </>
        )}
      </Card>
    </>
  )
}
