// Small presentational building blocks shared by the pages. Every value is rendered
// as text (React escapes it); nothing here renders HTML from the API.
import type { ReactNode } from 'react'
import type { ApiError } from '../api/client'
import type { AlertStatus, Band, RunStatus, Verdict } from '../api/types'
import { humanize } from '../lib/format'

export function cx(...parts: (string | false | null | undefined)[]): string {
  return parts.filter(Boolean).join(' ')
}

export function Card({ title, actions, children, className }: {
  title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string
}) {
  return (
    <section className={cx('min-w-0 rounded-xl border border-slate-800 bg-slate-900/70 p-4 shadow-sm', className)}>
      {(title || actions) && (
        <header className="mb-3 flex flex-wrap items-center justify-between gap-2">
          {title && <h2 className="text-sm font-semibold tracking-wide text-slate-200">{title}</h2>}
          {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
        </header>
      )}
      {children}
    </section>
  )
}

export function Stat({ label, value, hint, tone = 'default' }: {
  label: string; value: ReactNode; hint?: ReactNode; tone?: 'default' | 'danger' | 'warn' | 'ok'
}) {
  const toneClass = {
    default: 'text-slate-100', danger: 'text-red-300', warn: 'text-amber-300', ok: 'text-emerald-300',
  }[tone]
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
      <p className="text-xs font-medium uppercase tracking-wider text-slate-400">{label}</p>
      <p className={cx('mt-1 text-2xl font-semibold tabular-nums', toneClass)}>{value}</p>
      {hint && <p className="mt-1 text-xs text-slate-400">{hint}</p>}
    </div>
  )
}

const BAND_STYLE: Record<Band, string> = {
  high: 'bg-red-500/15 text-red-300 ring-red-500/40',
  medium: 'bg-amber-500/15 text-amber-200 ring-amber-500/40',
  low: 'bg-sky-500/15 text-sky-200 ring-sky-500/40',
}
const STATUS_STYLE: Record<string, string> = {
  new: 'bg-fuchsia-500/15 text-fuchsia-200 ring-fuchsia-500/40',
  investigating: 'bg-amber-500/15 text-amber-200 ring-amber-500/40',
  resolved: 'bg-emerald-500/15 text-emerald-200 ring-emerald-500/40',
  completed: 'bg-emerald-500/15 text-emerald-200 ring-emerald-500/40',
  running: 'bg-sky-500/15 text-sky-200 ring-sky-500/40',
  pending: 'bg-slate-500/20 text-slate-200 ring-slate-500/40',
  failed: 'bg-red-500/15 text-red-300 ring-red-500/40',
}
const VERDICT_STYLE: Record<Verdict, string> = {
  attack: 'bg-red-500/15 text-red-300 ring-red-500/40',
  suspicious: 'bg-amber-500/15 text-amber-200 ring-amber-500/40',
  benign: 'bg-emerald-500/15 text-emerald-200 ring-emerald-500/40',
}

function Pill({ className, children, title }: { className: string; children: ReactNode; title?: string }) {
  return (
    <span title={title} className={cx('inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium ring-1 ring-inset', className)}>
      {children}
    </span>
  )
}

export function BandBadge({ band }: { band: Band }) {
  return <Pill className={BAND_STYLE[band]} title={`Severity band: ${band}`}>{band}</Pill>
}
export function StatusBadge({ status }: { status: AlertStatus | RunStatus }) {
  return <Pill className={STATUS_STYLE[status] ?? STATUS_STYLE.pending!}>{humanize(status)}</Pill>
}
export function VerdictBadge({ verdict }: { verdict: Verdict }) {
  return <Pill className={VERDICT_STYLE[verdict]}>{verdict}</Pill>
}
export function Tag({ children, title }: { children: ReactNode; title?: string }) {
  return <Pill className="bg-slate-700/40 text-slate-200 ring-slate-600/60" title={title}>{children}</Pill>
}

export function Spinner({ label = 'Loading…' }: { label?: string }) {
  return (
    <div role="status" aria-live="polite" className="flex items-center gap-2 py-6 text-sm text-slate-400">
      <span aria-hidden="true" className="h-4 w-4 animate-spin rounded-full border-2 border-slate-600 border-t-sky-400" />
      {label}
    </div>
  )
}

export function EmptyState({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="rounded-lg border border-dashed border-slate-700 px-4 py-8 text-center">
      <p className="text-sm font-medium text-slate-200">{title}</p>
      {children && <div className="mt-1 text-sm text-slate-400">{children}</div>}
    </div>
  )
}

export function errorText(error: ApiError): string {
  switch (error.code) {
    case 'network_error':
      return 'The server cannot be reached. Check that it is running (scripts\\start.ps1).'
    case 'forbidden':
      return 'Your role does not allow this.'
    case 'storage_write_refused':
      return `Writes of this kind are stopped by the storage state: ${error.message} An administrator must check "storage status".`
    case 'insufficient_storage':
    case 'insufficient_storage_reserve':
    case 'storage_limit_reached':
      return `Not enough storage: ${error.message}`
    case 'too_many_requests':
      return `Too many requests. ${error.retryAfter ? `Try again in ${error.retryAfter} s.` : 'Wait a moment.'}`
    default:
      return error.message || 'The request failed.'
  }
}

export function ErrorState({ error, onRetry }: { error: ApiError; onRetry?: () => void }) {
  return (
    <div role="alert" className="rounded-lg border border-red-500/40 bg-red-500/10 p-4 text-sm text-red-200">
      <p className="font-medium">{errorText(error)}</p>
      <p className="mt-1 text-xs text-red-300/80">
        Code: {error.code}{error.requestId ? ` · request ${error.requestId}` : ''}
      </p>
      {onRetry && (
        <button type="button" onClick={onRetry} className="btn-secondary mt-3">Try again</button>
      )}
    </div>
  )
}

export function Notice({ tone = 'info', children }: { tone?: 'info' | 'warn' | 'ok' | 'error'; children: ReactNode }) {
  const style = {
    info: 'border-sky-500/40 bg-sky-500/10 text-sky-100',
    warn: 'border-amber-500/40 bg-amber-500/10 text-amber-100',
    ok: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-100',
    error: 'border-red-500/40 bg-red-500/10 text-red-200',
  }[tone]
  return (
    <div role={tone === 'error' ? 'alert' : 'status'} className={cx('rounded-lg border px-4 py-3 text-sm', style)}>
      {children}
    </div>
  )
}

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 className="text-xl font-semibold text-slate-50">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-slate-400">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </div>
  )
}

export function Pager({ page, pageSize, total, onPage }: {
  page: number; pageSize: number; total: number; onPage: (page: number) => void
}) {
  const pages = Math.max(1, Math.ceil(total / pageSize))
  return (
    <nav aria-label="Pagination" className="mt-3 flex items-center justify-between text-sm text-slate-400">
      <span>Page {page} of {pages} · {total.toLocaleString()} total</span>
      <span className="flex gap-2">
        <button type="button" className="btn-secondary" disabled={page <= 1} onClick={() => onPage(page - 1)}>Previous</button>
        <button type="button" className="btn-secondary" disabled={page >= pages} onClick={() => onPage(page + 1)}>Next</button>
      </span>
    </nav>
  )
}

export function KeyValue({ items }: { items: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-1 gap-x-6 gap-y-2 text-sm sm:grid-cols-2">
      {items.map(([k, v]) => (
        <div key={k} className="flex justify-between gap-3 border-b border-slate-800/80 pb-1">
          <dt className="text-slate-400">{k}</dt>
          <dd className="min-w-0 text-right text-slate-100 [overflow-wrap:anywhere]">{v}</dd>
        </div>
      ))}
    </dl>
  )
}
