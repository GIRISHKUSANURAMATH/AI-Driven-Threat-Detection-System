import { Link, useSearchParams } from 'react-router-dom'
import { api } from '../api/endpoints'
import type { Alert } from '../api/types'
import { BandBadge, Card, EmptyState, ErrorState, PageHeader, Spinner, StatusBadge, Tag } from '../components/ui'
import { formatDateTime, formatNumber, formatScore, humanize } from '../lib/format'
import { useKeyset } from '../lib/useApi'

const LIMIT = 50

export function AlertsPage() {
  const [params, setParams] = useSearchParams()
  const status = params.get('status') ?? 'open'
  const band = params.get('band') ?? ''
  const assignee = params.get('assignee') ?? ''
  const runId = params.get('run_id') ?? ''
  const filterKey = JSON.stringify({ status, band, assignee, runId })

  const list = useKeyset<Alert, number>(async (before) => {
    const page = await api.alerts({
      status: status === 'all' ? undefined : status, band: band || undefined,
      assignee: assignee || undefined, run_id: runId || undefined, limit: LIMIT, before_id: before ?? undefined,
    })
    return { items: page.items, next: page.next_before_id }
  }, filterKey)
  const { items, error, loading } = list

  const set = (key: string, value: string) => {
    const nextParams = new URLSearchParams(params)
    if (value) nextParams.set(key, value)
    else nextParams.delete(key)
    setParams(nextParams)
  }

  return (
    <>
      <PageHeader title="Alerts" subtitle="Groups of attack verdicts with a score of at least 0.95, newest first." />
      <Card
        title="Filters"
        actions={<button type="button" className="btn-secondary" onClick={list.reload}>Refresh</button>}
      >
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div className="space-y-1">
            <label htmlFor="f-status">Status</label>
            <select id="f-status" className="input" value={status} onChange={(e) => set('status', e.target.value)}>
              <option value="open">Open (new or investigating)</option>
              <option value="new">New</option><option value="investigating">Investigating</option>
              <option value="resolved">Resolved</option><option value="all">All</option>
            </select>
          </div>
          <div className="space-y-1">
            <label htmlFor="f-band">Severity band</label>
            <select id="f-band" className="input" value={band} onChange={(e) => set('band', e.target.value)}>
              <option value="">All bands</option><option value="high">High (≥ 0.999)</option>
              <option value="medium">Medium (≥ 0.99)</option><option value="low">Low (≥ 0.95)</option>
            </select>
          </div>
          <div className="space-y-1">
            <label htmlFor="f-assignee">Assignee</label>
            <select id="f-assignee" className="input" value={assignee} onChange={(e) => set('assignee', e.target.value)}>
              <option value="">Anyone</option><option value="me">Assigned to me</option><option value="unassigned">Unassigned</option>
            </select>
          </div>
          <div className="space-y-1">
            <label htmlFor="f-run">Run</label>
            <div className="flex gap-2">
              <input id="f-run" className="input font-mono text-xs" placeholder="any run" value={runId} readOnly />
              {runId && <button type="button" className="btn-secondary" onClick={() => set('run_id', '')}>Clear</button>}
            </div>
          </div>
        </div>
      </Card>

      <div className="mt-4">
        <Card title={`Alerts${items.length ? ` (${items.length}${list.hasMore ? '+' : ''})` : ''}`}>
          {error && <ErrorState error={error} onRetry={list.reload} />}
          {loading && items.length === 0 && <Spinner />}
          {!loading && !error && items.length === 0 && (
            <EmptyState title="No alerts match these filters">Try "All" statuses, or upload a run with attack traffic.</EmptyState>
          )}
          {items.length > 0 && (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr><th>Alert</th><th>Band</th><th>Category</th><th>Proto/service/state</th>
                    <th className="text-right">Flows</th><th className="text-right">Max score</th><th>Status</th><th>Created</th></tr>
                </thead>
                <tbody>
                  {items.map((a) => (
                    <tr key={a.id}>
                      <td><Link className="link" to={`/alerts/${a.id}`}>#{a.id}</Link></td>
                      <td><span className="flex flex-wrap gap-1"><BandBadge band={a.band} />{a.high_volume && <Tag>high volume</Tag>}</span></td>
                      <td>{a.is_overflow ? <Tag title="Groups beyond the per-run limit of 400 alerts">overflow</Tag> : a.predicted_category}</td>
                      <td className="font-mono text-xs">{a.is_overflow ? '—' : `${a.proto}/${a.service}/${a.state}`}</td>
                      <td className="text-right tabular-nums">{formatNumber(a.member_count)}</td>
                      <td className="text-right tabular-nums">{formatScore(a.max_score)}</td>
                      <td><span className="flex flex-wrap gap-1"><StatusBadge status={a.status} />{a.disposition && <Tag>{humanize(a.disposition)}</Tag>}</span></td>
                      <td className="whitespace-nowrap">{formatDateTime(a.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {list.hasMore && (
            <div className="mt-3">
              <button type="button" className="btn-secondary" disabled={loading} onClick={list.loadMore}>
                {loading ? 'Loading…' : 'Load more'}
              </button>
            </div>
          )}
        </Card>
      </div>
    </>
  )
}
