import { useState, type FormEvent } from 'react'
import { ApiError } from '../api/client'
import { api } from '../api/endpoints'
import { useAuth } from '../auth/AuthContext'
import { Card, KeyValue, Notice, PageHeader, errorText } from '../components/ui'
import { formatDateTime } from '../lib/format'

export function ChangePasswordForm({ forced = false }: { forced?: boolean }) {
  const { adoptToken } = useAuth()
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [repeat, setRepeat] = useState('')
  const [message, setMessage] = useState<{ tone: 'ok' | 'error'; text: string; problems?: string[] } | null>(null)
  const [busy, setBusy] = useState(false)

  async function submit(event: FormEvent) {
    event.preventDefault()
    if (next !== repeat) {
      setMessage({ tone: 'error', text: 'The new passwords do not match.' })
      return
    }
    setBusy(true)
    setMessage(null)
    try {
      const token = await api.changePassword(current, next)
      setCurrent(''); setNext(''); setRepeat('')
      await adoptToken(token.access_token)
      setMessage({ tone: 'ok', text: 'Password changed. Your other sessions have been signed out.' })
    } catch (reason) {
      if (reason instanceof ApiError) {
        const details = reason.details as { problems?: string[] } | undefined
        setMessage({ tone: 'error', text: errorText(reason), problems: details?.problems })
      } else {
        setMessage({ tone: 'error', text: 'The password could not be changed.' })
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <form onSubmit={submit} className="max-w-md space-y-4" noValidate>
      {forced && <Notice tone="warn">You must choose a new password before you can continue.</Notice>}
      {message && (
        <Notice tone={message.tone}>
          {message.text}
          {message.problems && (
            <ul className="mt-1 list-disc pl-5">{message.problems.map((p) => <li key={p}>{p}</li>)}</ul>
          )}
        </Notice>
      )}
      <div className="space-y-1">
        <label htmlFor="current-password">Current password</label>
        <input id="current-password" type="password" className="input" autoComplete="current-password"
          value={current} onChange={(e) => setCurrent(e.target.value)} required />
      </div>
      <div className="space-y-1">
        <label htmlFor="new-password">New password</label>
        <input id="new-password" type="password" className="input" autoComplete="new-password" aria-describedby="password-rules"
          value={next} onChange={(e) => setNext(e.target.value)} required />
        <p id="password-rules" className="text-xs text-slate-400">
          At least 12 characters; not a common password and not based on your username.
        </p>
      </div>
      <div className="space-y-1">
        <label htmlFor="repeat-password">Repeat the new password</label>
        <input id="repeat-password" type="password" className="input" autoComplete="new-password"
          value={repeat} onChange={(e) => setRepeat(e.target.value)} required />
      </div>
      <button type="submit" className="btn-primary" disabled={busy || !current || !next || !repeat}>
        {busy ? 'Changing…' : 'Change password'}
      </button>
    </form>
  )
}

export function ForcedPasswordChangePage() {
  const { signOut } = useAuth()
  return (
    <div className="flex min-h-screen items-center justify-center px-4">
      <main className="w-full max-w-md rounded-xl border border-slate-800 bg-slate-900/70 p-6">
        <h1 className="mb-4 text-lg font-semibold text-slate-50">Choose a new password</h1>
        <ChangePasswordForm forced />
        <button type="button" className="btn-secondary mt-4" onClick={() => void signOut()}>Sign out</button>
      </main>
    </div>
  )
}

export function AccountPage() {
  const { user } = useAuth()
  if (!user) return null
  return (
    <>
      <PageHeader title="Your account" />
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Account">
          <KeyValue items={[
            ['Username', user.username],
            ['Role', user.role],
            ['Last sign-in', formatDateTime(user.last_login_at)],
            ['Password changed', formatDateTime(user.password_changed_at)],
            ['Account created', formatDateTime(user.created_at)],
          ]} />
          <p className="mt-3 text-xs text-slate-400">
            Roles: viewers read; analysts also upload, export and work alerts; admins also see system
            status, the audit log and accounts. Accounts are managed by an administrator with the CLI.
          </p>
        </Card>
        <Card title="Change password"><ChangePasswordForm /></Card>
      </div>
    </>
  )
}
