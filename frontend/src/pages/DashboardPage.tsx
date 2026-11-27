import { Link } from 'react-router-dom'
import {
  Bar, BarChart, CartesianGrid, Cell, Legend, Pie, PieChart, ResponsiveContainer,
  Tooltip, XAxis, YAxis,
} from 'recharts'
import { api } from '../api/endpoints'
import type { Band, Summary } from '../api/types'
import { hasRole, useAuth } from '../auth/AuthContext'
import { Card, EmptyState, ErrorState, Notice, PageHeader, Spinner, Stat, StatusBadge, Tag } from '../components/ui'
import { formatDateTime, formatNumber, formatPercent } from '../lib/format'
import { useApi } from '../lib/useApi'
import { SystemPanel } from './SystemPage'

export const BAND_COLOR: Record<Band, string> = { high: '#f87171', medium: '#fbbf24', low: '#38bdf8' }
const TOOLTIP = {
  contentStyle: { background: '#0f172a', border: '1px solid #334155', borderRadius: 8, color: '#e2e8f0' },
  labelStyle: { color: '#cbd5e1' },
}

function SeverityChart({ summary }: { summary: Summary }) {
  const data = (['high', 'medium', 'low'] as Band[]).map((band) => ({
    band, value: summary.alerts_by_band[band] ?? 0,
  }))
  if (data.every((d) => d.value === 0)) return <EmptyState title="No alerts yet" />
  return (
    <figure aria-label="Alerts by severity band">
      <ResponsiveContainer width="100%" height={220}>
        <PieChart>
          <Pie data={data} dataKey="value" nameKey="band" innerRadius={55} outerRadius={85} paddingAngle={2}>
            {data.map((d) => <Cell key={d.band} fill={BAND_COLOR[d.band]} />)}
          </Pie>
          <Tooltip {...TOOLTIP} />
          <Legend />
        </PieChart>
      </ResponsiveContainer>
      <figcaption className="sr-only">
        {data.map((d) => `${d.band}: ${d.value}`).join(', ')}
      </figcaption>
    </figure>
  )
}

function TimelineChart({ summary }: { summary: Summary }) {
  const data = summary.timeline.map((d) => ({ ...d, label: d.day.slice(5) }))
  if (data.every((d) => d.alerts === 0 && d.attack_flows === 0)) {
    return <EmptyState title="No activity in the last 14 days" />
  }
  return (
    <figure aria-label="Alerts and attack verdicts per day, last 14 days">
      <ResponsiveContainer width="100%" height={240}>
        <BarChart data={data} margin={{ left: 0, right: 12, top: 8 }}>
          <CartesianGrid stroke="#1e293b" vertical={false} />
          <XAxis dataKey="label" stroke="#94a3b8" fontSize={12} />
          <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
          <Tooltip {...TOOLTIP} cursor={{ fill: '#1e293b' }} />
          <Legend />
          <Bar dataKey="attack_flows" name="Attack verdicts" fill="#38bdf8" radius={[3, 3, 0, 0]} />
          <Bar dataKey="alerts" name="Alerts" fill="#f87171" radius={[3, 3, 0, 0]} />
        </BarChart>
      </ResponsiveContainer>
      <figcaption className="sr-only">
        {data.filter((d) => d.alerts || d.attack_flows).map((d) => `${d.day}: ${d.alerts} alerts, ${d.attack_flows} attack verdicts`).join('; ')}
      </figcaption>
    </figure>
  )
}

function CategoryChart({ summary }: { summary: Summary }) {
  const data = Object.entries(summary.alert_categories).map(([category, count]) => ({ category, count }))
  if (data.length === 0) return <EmptyState title="No alert categories yet" />
  return (
    <figure aria-label="Alerts by predicted category">
      <ResponsiveContainer width="100%" height={Math.max(160, data.length * 30)}>
        <BarChart data={data} layout="vertical" margin={{ left: 24, right: 12 }}>
          <CartesianGrid stroke="#1e293b" horizontal={false} />
          <XAxis type="number" stroke="#94a3b8" fontSize={12} allowDecimals={false} />
          <YAxis type="category" dataKey="category" stroke="#94a3b8" fontSize={12} width={110} />
          <Tooltip {...TOOLTIP} />
          <Bar dataKey="count" name="Alerts" fill="#818cf8" radius={[0, 4, 4, 0]} />
        </BarChart>
      </ResponsiveContainer>
    </figure>
  )
}

export function DashboardPage() {
  const { user } = useAuth()
  const { data, error, loading, reload } = useApi(api.summary, 'summary')

  if (loading && !data) return <Spinner label="Loading the overview…" />
  if (error && !data) return <ErrorState error={error} onRetry={reload} />
  if (!data) return null
  const v = data.verdicts
  const attackShare = data.flows_scored > 0 ? v.attack / data.flows_scored : null

  return (
    <>
      <PageHeader
        title="Overview"
        subtitle={`Figures from the database, as of ${formatDateTime(data.generated_at)}.`}
        actions={<button type="button" className="btn-secondary" onClick={reload} disabled={loading}>Refresh</button>}
      />
      {data.runs_without_alerts > 0 && (
        <div className="mb-4">
          <Notice>
            {formatNumber(data.attack_verdicts_without_alerts)} of the attack verdicts come
            from {formatNumber(data.runs_without_alerts)} {data.runs_without_alerts === 1 ? 'run' : 'runs'} that
            completed before alerting existed. Those runs have no alerts, and they are never
            backfilled. To generate alerts for that data, upload the file again
            from <Link to="/runs" className="underline">Detection runs</Link>.
          </Notice>
        </div>
      )}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <Stat label="Open alerts" value={formatNumber(data.alerts_open)} tone={data.alerts_open ? 'warn' : 'default'}
          hint={`${formatNumber(data.alerts_open_assigned_to_me)} assigned to you · from ${formatNumber(data.alert_eligible_flows)} flows scoring ≥ ${data.alert_min_score}`} />
        <Stat label="High severity" value={formatNumber(data.alerts_by_band.high)} tone={data.alerts_by_band.high ? 'danger' : 'default'}
          hint={`${formatNumber(data.alerts_high_volume)} high-volume`} />
        <Stat label="Flows scored" value={formatNumber(data.flows_scored)} hint={`${formatNumber(data.runs_total)} ${data.runs_total === 1 ? 'run' : 'runs'}`} />
        <Stat label="Attack verdicts" value={formatNumber(v.attack)} hint={attackShare === null ? undefined : `${formatPercent(attackShare)} of scored flows`} />
        <Stat label="Suspicious" value={formatNumber(v.suspicious)} hint="anomalous, not alerted" />
        <Stat label="Benign" value={formatNumber(v.benign)} />
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <Card title="Alert severity" className="lg:col-span-1"><SeverityChart summary={data} /></Card>
        <Card title="Activity (last 14 days, UTC dates)" className="lg:col-span-2"><TimelineChart summary={data} /></Card>
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <Card title="Alert status" className="lg:col-span-1">
          <ul className="space-y-2 text-sm">
            {(['new', 'investigating', 'resolved'] as const).map((s) => (
              <li key={s} className="flex items-center justify-between">
                <StatusBadge status={s} />
                <Link className="link tabular-nums" to={`/alerts?status=${s}`}>{formatNumber(data.alerts_by_status[s])}</Link>
              </li>
            ))}
          </ul>
        </Card>
        <Card title="Alerts by predicted category" className="lg:col-span-2"><CategoryChart summary={data} /></Card>
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <Card title="Recent detection runs" className="lg:col-span-2"
          actions={<Link to="/runs" className="link text-sm">All runs</Link>}>
          {data.recent_runs.length === 0 ? (
            <EmptyState title="No runs yet">
              {hasRole(user, 'analyst') ? <Link className="link" to="/runs">Upload a CSV of flows</Link> : 'An analyst can upload a CSV of flows.'}
            </EmptyState>
          ) : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>File</th><th>Status</th><th className="text-right">Flows</th><th className="text-right">Attacks</th><th className="text-right">Alerts</th><th>Created</th></tr></thead>
                <tbody>
                  {data.recent_runs.map((r) => (
                    <tr key={r.id}>
                      <td><Link className="link" to={`/runs/${r.id}`}>{r.filename}</Link></td>
                      <td><StatusBadge status={r.status} /></td>
                      <td className="text-right tabular-nums">{formatNumber(r.rows_scored)}</td>
                      <td className="text-right tabular-nums">{formatNumber(r.attack_count)}</td>
                      <td className="text-right tabular-nums">{r.alerts_generated ? formatNumber(r.alert_count) : <Tag title="Run completed before alerts existed (stage B6)">none</Tag>}</td>
                      <td className="whitespace-nowrap">{formatDateTime(r.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
        {hasRole(user, 'admin') ? <SystemPanel compact /> : (
          <Card title="System">
            <p className="text-sm text-slate-400">
              The server is answering. Detailed readiness (database, model checks, storage state) is shown to administrators.
            </p>
          </Card>
        )}
      </div>
    </>
  )
}
