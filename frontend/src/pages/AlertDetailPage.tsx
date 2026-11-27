import { useEffect, useState, type FormEvent } from 'react'
import { Link, useParams } from 'react-router-dom'
import { ApiError } from '../api/client'
import { api } from '../api/endpoints'
import type { ActionRequest, Alert, AssignableUser, Disposition, Member } from '../api/types'
import { hasRole, useAuth } from '../auth/AuthContext'
import {
  BandBadge, Card, EmptyState, ErrorState, KeyValue, Notice, PageHeader, Spinner, StatusBadge,
  Tag, errorText,
} from '../components/ui'
import { formatDateTime, formatNumber, formatScore, humanize } from '../lib/format'
import { useApi, useKeyset } from '../lib/useApi'

export const MAX_NOTE = 2000
const DISPOSITIONS: Disposition[] = ['true_positive', 'false_positive', 'benign', 'inconclusive']

type Feedback = { tone: 'ok' | 'error' | 'warn'; text: string } | null

export function WorkflowPanel({ alert, onChanged }: { alert: Alert; onChanged: (alert: Alert | null) => void }) {
  const [busy, setBusy] = useState(false)
  const [feedback, setFeedback] = useState<Feedback>(null)
  const [assignee, setAssignee] = useState<string>('')
  const [disposition, setDisposition] = useState<Disposition>('true_positive')
  const [note, setNote] = useState('')
  const [people, setPeople] = useState<AssignableUser[] | null>(null)

  useEffect(() => {
    api.assignable().then(setPeople, () => setPeople([]))
  }, [])

  async function run(body: Omit<ActionRequest, 'row_version'>) {
    setBusy(true)
    setFeedback(null)
    try {
      const result = await api.act(alert.id, { ...body, row_version: alert.row_version })
      setFeedback(result.changed
        ? { tone: 'ok', text: `Done: ${humanize(body.action)}.` }
        : { tone: 'warn', text: 'Nothing to change: the alert was already in that state.' })
      if (body.action === 'note') setNote('')
      onChanged(result.alert)
    } catch (reason) {
      if (reason instanceof ApiError && reason.code === 'alert_version_conflict') {
        setFeedback({ tone: 'warn', text: 'Someone else changed this alert. It has been reloaded; check it and try again.' })
        onChanged(null)
      } else {
        setFeedback({ tone: 'error', text: reason instanceof ApiError ? errorText(reason) : 'The action failed.' })
      }
    } finally {
      setBusy(false)
    }
  }

  const resolved = alert.status === 'resolved'
  const submitNote = (e: FormEvent) => {
    e.preventDefault()
    if (note.trim()) void run({ action: 'note', note: note.trim() })
  }

  return (
    <Card title="Actions">
      <div className="space-y-4">
        {feedback && <Notice tone={feedback.tone}>{feedback.text}</Notice>}
        <div className="flex flex-wrap gap-2">
          {alert.status === 'new' && (
            <button type="button" className="btn-primary" disabled={busy} onClick={() => void run({ action: 'acknowledge' })}>Acknowledge</button>
          )}
          {resolved && (
            <button type="button" className="btn-secondary" disabled={busy} onClick={() => void run({ action: 'reopen' })}>Reopen</button>
          )}
          {alert.assignee_id !== null && !resolved && (
            <button type="button" className="btn-secondary" disabled={busy} onClick={() => void run({ action: 'unassign' })}>Unassign</button>
          )}
        </div>

        {!resolved && (
          <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => {
            e.preventDefault()
            if (assignee) void run({ action: 'assign', assignee_id: Number(assignee) })
          }}>
            <div className="space-y-1">
              <label htmlFor="assignee">Assign to</label>
              <select id="assignee" className="input w-48" value={assignee} onChange={(e) => setAssignee(e.target.value)} disabled={!people}>
                <option value="">{people ? 'Choose a person' : 'Loading…'}</option>
                {people?.map((p) => <option key={p.id} value={p.id}>{p.username} ({p.role})</option>)}
              </select>
            </div>
            <button type="submit" className="btn-secondary" disabled={busy || !assignee}>Assign</button>
          </form>
        )}

        {!resolved && (
          <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => {
            e.preventDefault()
            void run({ action: 'resolve', disposition })
          }}>
            <div className="space-y-1">
              <label htmlFor="disposition">Resolve as</label>
              <select id="disposition" className="input w-48" value={disposition} onChange={(e) => setDisposition(e.target.value as Disposition)}>
                {DISPOSITIONS.map((d) => <option key={d} value={d}>{humanize(d)}</option>)}
              </select>
            </div>
            <button type="submit" className="btn-primary" disabled={busy}>Resolve</button>
          </form>
        )}

        <form onSubmit={submitNote} className="space-y-1">
          <label htmlFor="note">Add a note</label>
          <textarea id="note" className="input min-h-20" maxLength={MAX_NOTE} value={note} aria-describedby="note-count"
            onChange={(e) => setNote(e.target.value)} />
          <div className="flex items-center justify-between">
            <span id="note-count" className="text-xs text-slate-400">{note.length} / {MAX_NOTE}</span>
            <button type="submit" className="btn-secondary" disabled={busy || !note.trim()}>Add note</button>
          </div>
        </form>
        <p className="text-xs text-slate-400">
          Each change is checked against version {alert.row_version}; if someone else changed the alert first,
          nothing is saved and the page reloads. An alert accepts at most 200 events.
        </p>
      </div>
    </Card>
  )
}

function MembersCard({ alertId }: { alertId: number }) {
  const list = useKeyset<Member, { score: number; row: number }>(async (after) => {
    const page = await api.members(alertId, { limit: 50, after_score: after?.score, after_row: after?.row })
    const next = page.next_after_score !== null && page.next_after_row !== null
      ? { score: page.next_after_score, row: page.next_after_row } : null
    return { items: page.items, next }
  }, `members-${alertId}`)
  const { items, error, loading } = list

  return (
    <Card title="Member flows (highest score first)">
      {error && <ErrorState error={error} onRetry={list.reload} />}
      {loading && items.length === 0 && <Spinner />}
      {!loading && !error && items.length === 0 && <EmptyState title="No member flows" />}
      {items.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead><tr><th>Row</th><th>Category</th><th className="text-right">Score</th><th className="text-right">Confidence</th><th>Proto/service/state</th><th>Anomalous</th><th>Notes</th></tr></thead>
            <tbody>
              {items.map((m) => (
                <tr key={m.row_number}>
                  <td className="tabular-nums">{m.row_number}</td>
                  <td>{m.predicted_category}</td>
                  <td className="text-right tabular-nums">{formatScore(m.attack_score)}</td>
                  <td className="text-right tabular-nums">{formatScore(m.category_confidence)}</td>
                  <td className="font-mono text-xs">{m.proto}/{m.service}/{m.state}</td>
                  <td>{m.is_anomalous ? 'yes' : 'no'}</td>
                  <td className="text-xs text-slate-400">{m.notes?.join('; ') ?? ''}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {list.hasMore && (
        <button type="button" className="btn-secondary mt-3" disabled={loading} onClick={list.loadMore}>
          {loading ? 'Loading…' : 'Load more'}
        </button>
      )}
    </Card>
  )
}

export function AlertDetailPage() {
  const { alertId = '' } = useParams()
  const id = Number(alertId)
  const { user } = useAuth()
  const [version, setVersion] = useState(0)
  const alertState = useApi(() => api.alert(id), `alert-${id}-${version}`)
  const eventsState = useApi(() => api.events(id), `events-${id}-${version}`)
  const alert = alertState.data

  if (!Number.isInteger(id) || id < 1) return <EmptyState title="No such alert" />
  if (alertState.loading && !alert) return <Spinner />
  if (alertState.error && !alert) return <ErrorState error={alertState.error} onRetry={alertState.reload} />
  if (!alert) return null
  const names = new Map<number, string>()
  for (const e of eventsState.data?.items ?? []) {
    if (e.actor_username) names.set(e.actor_id, e.actor_username)
    if (e.assignee_id !== null && e.assignee_username) names.set(e.assignee_id, e.assignee_username)
  }
  const title = alert.is_overflow ? `Overflow alert #${alert.id}` : `${alert.predicted_category ?? 'Alert'} #${alert.id}`

  return (
    <>
      <PageHeader title={title}
        subtitle={<>From run <Link className="link font-mono" to={`/runs/${alert.run_id}`}>{alert.run_id}</Link></>}
        actions={<><BandBadge band={alert.band} /><StatusBadge status={alert.status} /><Link className="btn-secondary" to="/alerts">All alerts</Link></>}
      />
      {alert.is_overflow && (
        <div className="mb-4"><Notice>This overflow alert holds the groups of this band beyond the run's limit of 400 alerts.</Notice></div>
      )}
      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Alert" className="lg:col-span-2">
          <KeyValue items={[
            ['Rank in run', String(alert.rank)],
            ['Member flows', formatNumber(alert.member_count)],
            ['Score range', `${formatScore(alert.min_score)} – ${formatScore(alert.max_score)}`],
            ['Proto / service / state', alert.is_overflow ? '—' : `${alert.proto} / ${alert.service} / ${alert.state}`],
            ['High volume', alert.high_volume ? 'yes (50 or more flows in the high band)' : 'no'],
            ['Disposition', humanize(alert.disposition)],
            ['Assignee', alert.assignee_id === null ? 'unassigned' : (names.get(alert.assignee_id) ?? `user #${alert.assignee_id}`)],
            ['Created', formatDateTime(alert.created_at)],
            ['Updated', formatDateTime(alert.updated_at)],
            ['Version', String(alert.row_version)],
          ]} />
        </Card>
        {hasRole(user, 'analyst')
          ? <WorkflowPanel alert={alert} onChanged={() => setVersion((v) => v + 1)} />
          : <Card title="Actions"><p className="text-sm text-slate-400">Viewers can read alerts; analysts work them.</p></Card>}
      </div>
      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <div className="min-w-0 lg:col-span-2"><MembersCard alertId={alert.id} /></div>
        <Card title={`History (${alert.event_count} ${alert.event_count === 1 ? 'event' : 'events'}; at most 200 per alert)`}>
          {eventsState.error && <ErrorState error={eventsState.error} onRetry={eventsState.reload} />}
          {eventsState.data && eventsState.data.items.length === 0 && <EmptyState title="No actions yet" />}
          <ol className="space-y-3">
            {eventsState.data?.items.map((e) => (
              <li key={e.seq} className="border-l-2 border-slate-700 pl-3 text-sm">
                <p className="text-slate-100">
                  <span className="font-medium">{e.actor_username ?? `user #${e.actor_id}`}</span> {humanize(e.action)}
                  {e.action === 'assign' && e.assignee_id !== null && <> to {e.assignee_username ?? `user #${e.assignee_id}`}</>}
                  {e.from_status !== e.to_status && <> · {e.from_status} → {e.to_status}</>}
                  {e.disposition && <> · <Tag>{humanize(e.disposition)}</Tag></>}
                </p>
                {e.note && <p className="mt-1 whitespace-pre-wrap break-words text-slate-300">{e.note}</p>}
                <p className="text-xs text-slate-500">{formatDateTime(e.occurred_at)}</p>
              </li>
            ))}
          </ol>
        </Card>
      </div>
    </>
  )
}
