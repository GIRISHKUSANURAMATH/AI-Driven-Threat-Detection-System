import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { ApiError, onSessionChange, refreshSession, setAccessToken } from '../api/client'
import { api } from '../api/endpoints'
import type { Me, Role } from '../api/types'

const RANK: Record<Role, number> = { viewer: 0, analyst: 1, admin: 2 }

export function hasRole(user: Me | null, minimum: Role): boolean {
  return user !== null && RANK[user.role] >= RANK[minimum]
}

type Status = 'checking' | 'signed-out' | 'signed-in'

interface AuthState {
  status: Status
  user: Me | null
  /** Why the last session ended (shown on the sign-in page), if it did. */
  notice: string | null
  serverUnreachable: boolean
  signIn: (username: string, password: string) => Promise<void>
  signOut: () => Promise<void>
  reloadUser: () => Promise<void>
  adoptToken: (token: string) => Promise<void>
}

const AuthContext = createContext<AuthState | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<Status>('checking')
  const [user, setUser] = useState<Me | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [serverUnreachable, setServerUnreachable] = useState(false)

  const loadUser = useCallback(async () => {
    const me = await api.me()
    setUser(me)
    setStatus('signed-in')
  }, [])

  // On load: an existing refresh cookie restores the session without a password.
  useEffect(() => {
    let cancelled = false
    ;(async () => {
      try {
        const token = await refreshSession()
        if (cancelled) return
        if (token) {
          await loadUser()
        } else {
          setStatus('signed-out')
        }
      } catch (error) {
        if (cancelled) return
        if (error instanceof ApiError && error.code === 'network_error') setServerUnreachable(true)
        if (error instanceof ApiError && error.status === 429) {
          const wait = error.retryAfter ? ` about ${error.retryAfter} seconds` : ' a minute'
          setNotice(`Too many session checks in a short time (for example, many page reloads). If you were signed in, your session has not ended: wait${wait}, then reload the page.`)
        }
        setStatus('signed-out')
      }
    })()
    return () => {
      cancelled = true
    }
  }, [loadUser])

  useEffect(() => onSessionChange((event) => {
    if (event === 'expired') {
      setAccessToken(null)
      setUser(null)
      setNotice('Your session has ended. Sign in again.')
      setStatus('signed-out')
    }
  }), [])

  const signIn = useCallback(async (username: string, password: string) => {
    const token = await api.login(username, password)
    setAccessToken(token.access_token)
    setNotice(null)
    setServerUnreachable(false)
    await loadUser()
  }, [loadUser])

  const signOut = useCallback(async () => {
    try {
      await api.logout()
    } catch (error) {
      // The local session ends either way; the server-side session expires on its own.
      console.error('Sign-out request failed', error)
    }
    setAccessToken(null)
    setUser(null)
    setNotice('You have signed out.')
    setStatus('signed-out')
  }, [])

  const adoptToken = useCallback(async (token: string) => {
    setAccessToken(token)
    await loadUser()
  }, [loadUser])

  const value = useMemo<AuthState>(() => ({
    status, user, notice, serverUnreachable, signIn, signOut, reloadUser: loadUser, adoptToken,
  }), [status, user, notice, serverUnreachable, signIn, signOut, loadUser, adoptToken])

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth(): AuthState {
  const value = useContext(AuthContext)
  if (!value) throw new Error('useAuth must be used inside <AuthProvider>')
  return value
}
