import { useState, type FormEvent } from 'react'
import { ApiError } from '../api/client'
import { useAuth } from '../auth/AuthContext'
import { ModelNotice } from '../components/Layout'
import { Notice, errorText } from '../components/ui'

export function LoginPage() {
  const { signIn, notice, serverUnreachable } = useAuth()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  async function submit(event: FormEvent) {
    event.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await signIn(username.trim(), password)
    } catch (reason) {
      setPassword('')
      if (reason instanceof ApiError) {
        setError(reason.code === 'invalid_credentials'
          ? 'The username or password is not correct, or the account is locked or inactive.'
          : errorText(reason))
      } else {
        setError('Sign-in failed.')
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center px-4">
      <main className="w-full max-w-sm">
        <div className="mb-6 flex items-center gap-3">
          <img src="/favicon.svg" alt="" className="h-10 w-10" />
          <div>
            <h1 className="text-lg font-semibold text-slate-50">Threat Detection Console</h1>
            <p className="text-sm text-slate-400">Sign in to continue</p>
          </div>
        </div>
        <form onSubmit={submit} className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/70 p-6" noValidate>
          {serverUnreachable && <Notice tone="error">The server cannot be reached. Start it with scripts\start.ps1.</Notice>}
          {notice && !error && <Notice>{notice}</Notice>}
          {error && <Notice tone="error">{error}</Notice>}
          <div className="space-y-1">
            <label htmlFor="username">Username</label>
            <input id="username" className="input" autoComplete="username" required maxLength={64}
              value={username} onChange={(e) => setUsername(e.target.value)} autoFocus />
          </div>
          <div className="space-y-1">
            <label htmlFor="password">Password</label>
            <input id="password" type="password" className="input" autoComplete="current-password" required
              maxLength={1024} value={password} onChange={(e) => setPassword(e.target.value)} />
          </div>
          <button type="submit" className="btn-primary w-full" disabled={busy || !username || !password}>
            {busy ? 'Signing in…' : 'Sign in'}
          </button>
        </form>
        <div className="mt-4"><ModelNotice /></div>
      </main>
    </div>
  )
}
