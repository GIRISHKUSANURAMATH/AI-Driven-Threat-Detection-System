import { api } from '../api/endpoints'
import { Card, ErrorState, Notice, PageHeader, Spinner, Tag } from '../components/ui'
import { useApi } from '../lib/useApi'

function Line({ label, ok, value }: { label: string; ok: boolean | null; value: string }) {
  const tone = ok === null ? 'text-slate-300' : ok ? 'text-emerald-300' : 'text-red-300'
  return (
    <li className="flex items-center justify-between gap-3 text-sm">
      <span className="text-slate-400">{label}</span>
      <span className={tone}>{value}</span>
    </li>
  )
}

export function SystemPanel({ compact = false }: { compact?: boolean }) {
  const { data, error, loading, reload } = useApi(api.readiness, 'readiness')
  const body = (() => {
    if (loading && !data) return <Spinner label="Checking readiness…" />
    if (error && !data) {
      return <ErrorState error={error} onRetry={reload} />
    }
    if (!data) return null
    return (
      <>
        <ul className="space-y-2">
          <Line label="Overall" ok={data.status === 'ready'} value={data.status === 'ready' ? 'ready' : 'not ready'} />
          <Line label="Database" ok={data.database === 'ok'} value={data.database} />
          <Line label="Model" ok={data.model.status === 'ready'} value={`${data.model.status}${data.model.version ? ` (${data.model.version})` : ''}`} />
          <Line label="Storage" ok={data.storage === 'ok'} value={data.storage} />
          <Line label="Alert policy" ok={data.alert_policy === 'ok'} value={data.alert_policy} />
        </ul>
        {(data.storage_blocked.length > 0 || data.storage_pending.length > 0) && (
          <div className="mt-3">
            <Notice tone="warn">
              Some writes are stopped. Blocked: {data.storage_blocked.join(', ') || 'none'}; pending
              verification: {data.storage_pending.join(', ') || 'none'}. Stop the server and run
              <code className="mx-1">python -m threat_api.cli storage status</code> (docs/OPERATOR_GUIDE.md).
            </Notice>
          </div>
        )}
        {data.model.message && <p className="mt-3 text-xs text-slate-400">{data.model.message}</p>}
        {!compact && data.model_checks.length > 0 && (
          <div className="mt-4 table-wrap">
            <table>
              <thead><tr><th>Model check</th><th>Result</th><th>Detail</th></tr></thead>
              <tbody>
                {data.model_checks.map((c) => (
                  <tr key={c.name}>
                    <td>{c.name}</td>
                    <td>{c.passed ? <Tag>pass</Tag> : <span className="text-red-300">fail</span>}</td>
                    <td className="text-slate-400">{c.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </>
    )
  })()
  return (
    <Card title="System readiness" actions={<button type="button" className="btn-secondary" onClick={reload}>Check again</button>}>
      {body}
    </Card>
  )
}

export function SystemPage() {
  return (
    <>
      <PageHeader title="System status" subtitle="Readiness of the database, the model and storage admission." />
      <SystemPanel />
      <div className="mt-4">
        <Card title="Operator commands (server stopped)">
          <ul className="list-disc space-y-1 pl-5 text-sm text-slate-300">
            <li><code>python -m threat_api.cli storage status</code>: storage state and reserves (read only)</li>
            <li><code>python -m threat_api.cli db-status</code>: schema revision (read only)</li>
            <li><code>scripts\backup_db.ps1</code>: verified backup of the database to a new folder (server stopped)</li>
            <li>Recovery of a pending or blocked class: docs/OPERATOR_GUIDE.md</li>
          </ul>
        </Card>
      </div>
    </>
  )
}
