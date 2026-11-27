import { useState, type FormEvent } from 'react'
import { api } from '../api/endpoints'
import type { AuditEntry } from '../api/types'
import { Card, EmptyState, ErrorState, PageHeader, Spinner, Tag } from '../components/ui'
import { formatDateTime, parseUtc } from '../lib/format'
import { useApi, useKeyset } from '../lib/useApi'

export function AuditPage() {
  const [filters, setFilters] = useState({ action: '', outcome: '', username: '' })
  const [applied, setApplied] = useState(filters)
  const list = useKeyset<AuditEntry, number>(async (before) => {
    const page = await api.audit({
      action: applied.action || undefined, outcome: applied.outcome || undefined,
      username: applied.username || undefined, before_id: before ?? undefined, limit: 50,
    })
    return { items: page.items, next: page.next_before_id }
  }, JSON.stringify(applied))
  const { items, error, loading } = list

  const submit = (e: FormEvent) => { e.preventDefault(); setApplied({ ...filters }) }

  return (
    <>
      <PageHeader title="Audit log" subtitle="Every security-relevant action, newest first. Read only: entries cannot be changed or deleted here." />
      <Card title="Filters">
        <form onSubmit={submit} className="grid grid-cols-1 gap-3 sm:grid-cols-4">
          <div className="space-y-1">
            <label htmlFor="a-action">Action (end with a dot for a prefix)</label>
            <input id="a-action" className="input" placeholder="auth. or alert.resolve" value={filters.action}
              onChange={(e) => setFilters({ ...filters, action: e.target.value.trim() })} />
          </div>
          <div className="space-y-1">
            <label htmlFor="a-outcome">Outcome</label>
            <select id="a-outcome" className="input" value={filters.outcome} onChange={(e) => setFilters({ ...filters, outcome: e.target.value })}>
              <option value="">Any</option><option value="success">success</option><option value="failed">failed</option>
              <option value="denied">denied</option><option value="refused">refused</option>
            </select>
          </div>
          <div className="space-y-1">
            <label htmlFor="a-user">Username</label>
            <input id="a-user" className="input" value={filters.username} onChange={(e) => setFilters({ ...filters, username: e.target.value })} />
          </div>
          <div className="flex items-end"><button type="submit" className="btn-primary">Apply</button></div>
        </form>
      </Card>
      <div className="mt-4">
        <Card title="Entries">
          {error && <ErrorState error={error} onRetry={list.reload} />}
          {loading && items.length === 0 && <Spinner />}
          {!loading && !error && items.length === 0 && <EmptyState title="No entries match" />}
          {items.length > 0 && (
            <div className="table-wrap">
              <table>
                <thead><tr><th>When</th><th>User</th><th>Action</th><th>Outcome</th><th>Target</th><th>Address</th><th>Details</th></tr></thead>
                <tbody>
                  {items.map((e) => (
                    <tr key={e.id}>
                      <td className="whitespace-nowrap">{formatDateTime(e.occurred_at)}</td>
                      <td>{e.username_snapshot ?? '—'}</td>
                      <td className="font-mono text-xs">{e.action}</td>
                      <td>{e.outcome === 'success' ? <Tag>{e.outcome}</Tag> : <span className="text-amber-200">{e.outcome}</span>}</td>
                      <td className="text-xs">{e.target_type ? `${e.target_type} ${e.target_id ?? ''}` : '—'}</td>
                      <td className="font-mono text-xs">{e.client_ip ?? '—'}</td>
                      <td className="max-w-md break-all font-mono text-xs text-slate-400">{e.details ? JSON.stringify(e.details) : ''}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {list.hasMore && <button type="button" className="btn-secondary mt-3" disabled={loading} onClick={list.loadMore}>Load more</button>}
        </Card>
      </div>
    </>
  )
}

/** Locked now: ``locked_until`` is in the future. The API sends UTC with a zone suffix. */
export function isLocked(lockedUntil: string | null, now: Date = new Date()): boolean {
  const until = parseUtc(lockedUntil)
  return until !== null && until > now
}

export function AccountsPage() {
  const { data, error, loading, reload } = useApi(api.accounts, 'accounts')
  return (
    <>
      <PageHeader title="Accounts" subtitle="Read only. Accounts are created and changed with the CLI while the server is stopped." />
      <Card title="Accounts" actions={<button type="button" className="btn-secondary" onClick={reload}>Refresh</button>}>
        {loading && !data && <Spinner />}
        {error && <ErrorState error={error} onRetry={reload} />}
        {data && (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Username</th><th>Role</th><th>Status</th><th>Last sign-in</th><th>Created</th></tr></thead>
              <tbody>
                {data.map((u) => (
                  <tr key={u.id}>
                    <td>{u.username}</td>
                    <td>{u.role}</td>
                    <td className="space-x-1">
                      {u.is_active ? <Tag>active</Tag> : <span className="text-red-300">inactive</span>}
                      {u.must_change_password && <Tag>must change password</Tag>}
                      {isLocked(u.locked_until) && <span className="text-amber-200">locked</span>}
                    </td>
                    <td className="whitespace-nowrap">{formatDateTime(u.last_login_at)}</td>
                    <td className="whitespace-nowrap">{formatDateTime(u.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <div className="mt-4">
        <Card title="Managing accounts (server stopped, from the backend folder)">
          <ul className="list-disc space-y-1 pl-5 font-mono text-xs text-slate-300">
            <li>..\.venv\Scripts\python.exe -m threat_api.cli create-user --username NAME --role analyst</li>
            <li>..\.venv\Scripts\python.exe -m threat_api.cli set-role --username NAME --role viewer</li>
            <li>..\.venv\Scripts\python.exe -m threat_api.cli deactivate-user --username NAME</li>
            <li>..\.venv\Scripts\python.exe -m threat_api.cli reset-password --username NAME</li>
          </ul>
        </Card>
      </div>
    </>
  )
}
