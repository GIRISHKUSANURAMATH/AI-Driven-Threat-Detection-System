import { useEffect, useState } from 'react'
import { Link, useParams, useSearchParams } from 'react-router-dom'
import { ApiError } from '../api/client'
import { api } from '../api/endpoints'
import type { Verdict } from '../api/types'
import { hasRole, useAuth } from '../auth/AuthContext'
import {
  BandBadge, Card, EmptyState, ErrorState, KeyValue, Notice, PageHeader, Pager, Spinner,
  StatusBadge, Tag, VerdictBadge, errorText,
} from '../components/ui'
import { formatBytes, formatDateTime, formatDuration, formatNumber, formatPercent, formatScore, humanize } from '../lib/format'
import { useApi } from '../lib/useApi'

const PAGE_SIZE = 50

function ExportButton({ runId, filename }: { runId: string; filename: string }) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  async function download() {
    setBusy(true)
    setError(null)
    try {
      const response = await api.exportCsv(runId)
      const blob = await response.blob()
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `${filename.replace(/\.csv$/i, '')}-results.csv`
      document.body.appendChild(a)
      a.click()
      a.remove()
      window.setTimeout(() => URL.revokeObjectURL(url), 10_000)
    } catch (reason) {
      setError(reason instanceof ApiError ? errorText(reason) : 'The export failed.')
    } finally {
      setBusy(false)
    }
  }
  return (
    <span className="flex items-center gap-2">
      <button type="button" className="btn-secondary" onClick={() => void download()} disabled={busy}>
        {busy ? 'Exporting…' : 'Export CSV'}
      </button>
      {error && <span role="alert" className="text-xs text-red-300">{error}</span>}
    </span>
  )
}

function RunAlertsCard({ runId }: { runId: string }) {
  const { data, error, loading, reload } = useApi(() => api.runAlerts(runId), `run-alerts-${runId}`)
  return (
    <Card title="Alerts for this run" actions={<Link className="link text-sm" to={`/alerts?run_id=${runId}`}>Open in alert list</Link>}>
      {loading && !data && <Spinner />}
      {error && <ErrorState error={error} onRetry={reload} />}
      {data && !data.alerts_generated && (
        <Notice>No alerts were generated for this run: it completed before alerting existed (stage B6), or it did not complete. Runs are never backfilled.</Notice>
      )}
      {data && data.alerts_generated && data.items.length === 0 && (
        <EmptyState title="No alerts">No flow met the policy: an attack verdict with a score of at least 0.95.</EmptyState>
      )}
      {data && data.items.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead><tr><th>#</th><th>Band</th><th>Category</th><th>Service</th><th className="text-right">Flows</th><th className="text-right">Max score</th><th>Status</th></tr></thead>
            <tbody>
              {data.items.map((a) => (
                <tr key={a.id}>
                  <td><Link className="link" to={`/alerts/${a.id}`}>{a.rank}</Link></td>
                  <td><BandBadge band={a.band} />{a.high_volume && <span className="ml-1"><Tag>high volume</Tag></span>}</td>
                  <td>{a.is_overflow ? <Tag title="Groups beyond the per-run limit">overflow</Tag> : (a.predicted_category ?? '—')}</td>
                  <td className="font-mono text-xs">{a.is_overflow ? '—' : `${a.proto ?? ''}/${a.service ?? ''}/${a.state ?? ''}`}</td>
                  <td className="text-right tabular-nums">{formatNumber(a.member_count)}</td>
                  <td className="text-right tabular-nums">{formatScore(a.max_score)}</td>
                  <td><StatusBadge status={a.status} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {data && data.alerts_generated && (
        <p className="mt-2 text-xs text-slate-400">
          {formatNumber(data.alert_eligible_flows)} eligible flows grouped into {formatNumber(data.alert_count)} alerts
          ({formatNumber(data.alert_overflow_count)} overflow).
        </p>
      )}
    </Card>
  )
}

function RecordsCard({ runId }: { runId: string }) {
  const [params, setParams] = useSearchParams()
  const page = Math.max(1, Number(params.get('page') ?? 1) || 1)
  const verdict = (params.get('verdict') ?? '') as Verdict | ''
  const sort = params.get('sort') === 'attack_score' ? 'attack_score' : 'row_number'
  const query = {
    page, page_size: PAGE_SIZE, verdict: verdict || undefined, sort,
    order: sort === 'attack_score' ? 'desc' : 'asc',
  }
  const { data, error, loading, reload } = useApi(() => api.records(runId, query), `${runId}-${JSON.stringify(query)}`)
  const set = (changes: Record<string, string | null>) => {
    const next = new URLSearchParams(params)
    for (const [k, v] of Object.entries(changes)) {
      if (v === null || v === '') next.delete(k)
      else next.set(k, v)
    }
    setParams(next)
  }
  return (
    <Card title="Scored flows" actions={
      <>
        <label htmlFor="verdict" className="sr-only">Verdict</label>
        <select id="verdict" className="input w-36" value={verdict} onChange={(e) => set({ verdict: e.target.value, page: null })}>
          <option value="">All verdicts</option><option value="attack">attack</option>
          <option value="suspicious">suspicious</option><option value="benign">benign</option>
        </select>
        <label htmlFor="sort" className="sr-only">Sort</label>
        <select id="sort" className="input w-44" value={sort} onChange={(e) => set({ sort: e.target.value, page: null })}>
          <option value="row_number">File order</option><option value="attack_score">Highest score first</option>
        </select>
      </>
    }>
      {loading && !data && <Spinner />}
      {error && <ErrorState error={error} onRetry={reload} />}
      {data && data.items.length === 0 && <EmptyState title="No flows match" />}
      {data && data.items.length > 0 && (
        <>
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>Row</th><th>Verdict</th><th>Category</th><th className="text-right">Score</th><th className="text-right">Anomaly pct.</th>
                  <th>Proto/service/state</th><th className="text-right">Bytes (src/dst)</th><th>Ground truth</th></tr>
              </thead>
              <tbody>
                {data.items.map((r) => (
                  <tr key={r.row_number}>
                    <td className="tabular-nums">{r.row_number}</td>
                    <td><VerdictBadge verdict={r.verdict} /></td>
                    <td>{r.predicted_category}{r.category_reliability === 'low' && <span className="ml-1"><Tag title="Low validation precision or recall for this category">low reliability</Tag></span>}</td>
                    <td className="text-right tabular-nums">{formatScore(r.attack_score)}</td>
                    <td className="text-right tabular-nums">{formatPercent(r.anomaly_percentile / 100, 0)}</td>
                    <td className="font-mono text-xs">{r.proto}/{r.service}/{r.state}</td>
                    <td className="text-right tabular-nums">{formatNumber(r.sbytes)} / {formatNumber(r.dbytes)}</td>
                    <td>{r.ground_truth_category ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pager page={data.page} pageSize={data.page_size} total={data.total} onPage={(p) => set({ page: String(p) })} />
        </>
      )}
    </Card>
  )
}

export function RunDetailPage() {
  const { runId = '' } = useParams()
  const { user } = useAuth()
  const { data: run, error, loading, reload } = useApi(() => api.run(runId), `run-${runId}`)
  const active = run?.status === 'pending' || run?.status === 'running'
  useEffect(() => {
    if (!active) return
    const timer = window.setInterval(reload, 3000)
    return () => window.clearInterval(timer)
  }, [active, reload])

  if (loading && !run) return <Spinner />
  if (error && !run) return <ErrorState error={error} onRetry={reload} />
  if (!run) return null
  const summary = (run.rejection_summary ?? {}) as { by_field?: Record<string, number>; first_rejected_rows?: number[] }
  const rejected = Object.entries(summary.by_field ?? {})
  return (
    <>
      <PageHeader
        title={run.filename}
        subtitle={<>Run <span className="font-mono">{run.id}</span></>}
        actions={<>
          <StatusBadge status={run.status} />
          {run.status === 'completed' && hasRole(user, 'analyst') && <ExportButton runId={run.id} filename={run.filename} />}
          <Link className="btn-secondary" to="/runs">Back to runs</Link>
        </>}
      />
      {active && <div className="mb-4"><Notice>Scoring in progress; this page refreshes every 3 seconds.</Notice></div>}
      {run.status === 'failed' && <div className="mb-4"><Notice tone="error">The run failed: {humanize(run.error_code)}.</Notice></div>}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Run">
          <KeyValue items={[
            ['Rows received', formatNumber(run.rows_received)],
            ['Rows scored', formatNumber(run.rows_scored)],
            ['Rows rejected', formatNumber(run.rows_rejected)],
            ['File size', formatBytes(run.file_bytes)],
            ['Created', formatDateTime(run.created_at)],
            ['Duration', formatDuration(run.duration_ms)],
            ['Model', run.model_version],
            ['Attack threshold', formatScore(run.attack_threshold)],
            ['Ground truth in file', run.has_ground_truth ? 'yes' : 'no'],
            ['SHA-256', <span key="h" className="font-mono text-xs">{run.file_sha256}</span>],
          ]} />
        </Card>
        <Card title="Verdicts">
          <KeyValue items={[
            ['Attack', formatNumber(run.attack_count)],
            ['Suspicious (anomalous)', formatNumber(run.suspicious_count)],
            ['Benign', formatNumber(run.benign_count)],
            ...Object.entries(run.category_counts ?? {}).map(([k, v]) => [`Category: ${k}`, formatNumber(v)] as [string, string]),
          ]} />
          {rejected.length > 0 && (
            <p className="mt-3 text-xs text-slate-400">
              Problems by column: {rejected.map(([k, v]) => `${k} ${String(v)}`).join(', ')}
              {summary.first_rejected_rows && summary.first_rejected_rows.length > 0 &&
                ` · first rejected rows: ${summary.first_rejected_rows.slice(0, 10).join(', ')}`}
            </p>
          )}
        </Card>
      </div>
      {run.status === 'completed' && (
        <div className="mt-4 space-y-4">
          <RunAlertsCard runId={run.id} />
          <RecordsCard runId={run.id} />
        </div>
      )}
    </>
  )
}
