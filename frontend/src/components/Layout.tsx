import { useEffect, useState, type ReactNode } from 'react'
import { NavLink, Outlet } from 'react-router-dom'
import { api } from '../api/endpoints'
import { hasRole, useAuth } from '../auth/AuthContext'
import { cx } from './ui'

interface NavItem { to: string; label: string; minimum?: 'viewer' | 'analyst' | 'admin'; end?: boolean }

const NAV: { heading: string; items: NavItem[] }[] = [
  { heading: 'Monitor', items: [
    { to: '/', label: 'Overview', end: true },
    { to: '/alerts', label: 'Alerts' },
    { to: '/runs', label: 'Detection runs' },
  ] },
  { heading: 'Model', items: [{ to: '/model', label: 'Model & evaluation' }] },
  { heading: 'Administration', items: [
    { to: '/admin/system', label: 'System status', minimum: 'admin' },
    { to: '/admin/audit', label: 'Audit log', minimum: 'admin' },
    { to: '/admin/users', label: 'Accounts', minimum: 'admin' },
  ] },
]

/** Polls GET /health every 30 s and watches the browser's online state. */
function useConnection(): 'online' | 'offline' | 'unreachable' {
  const [state, setState] = useState<'online' | 'offline' | 'unreachable'>(
    typeof navigator !== 'undefined' && !navigator.onLine ? 'offline' : 'online')
  useEffect(() => {
    let alive = true
    const check = () => {
      if (!navigator.onLine) { setState('offline'); return }
      api.health().then(() => alive && setState('online'), () => alive && setState('unreachable'))
    }
    const timer = window.setInterval(check, 30_000)
    window.addEventListener('online', check)
    window.addEventListener('offline', check)
    return () => {
      alive = false
      window.clearInterval(timer)
      window.removeEventListener('online', check)
      window.removeEventListener('offline', check)
    }
  }, [])
  return state
}

function NavLinks({ onNavigate }: { onNavigate?: () => void }) {
  const { user } = useAuth()
  return (
    <nav aria-label="Main" className="space-y-6">
      {NAV.map((group) => {
        const items = group.items.filter((i) => !i.minimum || hasRole(user, i.minimum))
        if (items.length === 0) return null
        return (
          <div key={group.heading}>
            <p className="px-3 text-xs font-semibold uppercase tracking-wider text-slate-500">{group.heading}</p>
            <ul className="mt-2 space-y-1">
              {items.map((item) => (
                <li key={item.to}>
                  <NavLink
                    to={item.to}
                    end={item.end}
                    onClick={onNavigate}
                    className={({ isActive }) => cx(
                      'block rounded-md px-3 py-2 text-sm',
                      isActive ? 'bg-sky-500/15 text-sky-200' : 'text-slate-300 hover:bg-slate-800 hover:text-slate-100',
                    )}
                  >
                    {item.label}
                  </NavLink>
                </li>
              ))}
            </ul>
          </div>
        )
      })}
    </nav>
  )
}

function Brand() {
  return (
    <div className="flex items-center gap-2 px-3">
      <img src="/favicon.svg" alt="" className="h-7 w-7" />
      <div>
        <p className="text-sm font-semibold text-slate-50">Threat Detection</p>
        <p className="text-xs text-slate-400">SOC console</p>
      </div>
    </div>
  )
}

export function ModelNotice() {
  return (
    <p className="text-xs text-amber-200/90">
      Research model, not production-validated: alerts are leads for analyst review, not confirmed incidents.
    </p>
  )
}

export function Layout({ children }: { children?: ReactNode }) {
  const { user, signOut } = useAuth()
  const connection = useConnection()
  const [menuOpen, setMenuOpen] = useState(false)

  return (
    <div className="min-h-screen lg:flex">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:left-2 focus:top-2 focus:z-50 focus:rounded focus:bg-sky-600 focus:px-3 focus:py-2 focus:text-white">
        Skip to content
      </a>
      <aside className="hidden w-60 shrink-0 border-r border-slate-800 bg-slate-950 py-5 lg:block">
        <Brand />
        <div className="mt-8 px-2"><NavLinks /></div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex items-center justify-between gap-3 border-b border-slate-800 bg-slate-950/95 px-4 py-3 backdrop-blur">
          <div className="flex items-center gap-3">
            <button
              type="button"
              className="btn-secondary lg:hidden"
              aria-expanded={menuOpen}
              aria-controls="mobile-nav"
              onClick={() => setMenuOpen((v) => !v)}
            >
              Menu
            </button>
            <div className="lg:hidden"><Brand /></div>
            <div className="hidden lg:block"><ModelNotice /></div>
          </div>
          <div className="hidden items-center gap-3 text-sm sm:flex">
            <span className="text-slate-300">
              {user?.username} <span className="text-slate-500">· {user?.role}</span>
            </span>
            <NavLink to="/account" className="btn-secondary">Account</NavLink>
            <button type="button" className="btn-secondary" onClick={() => void signOut()}>Sign out</button>
          </div>
        </header>

        {menuOpen && (
          <div id="mobile-nav" className="border-b border-slate-800 bg-slate-950 px-2 py-4 lg:hidden">
            <NavLinks onNavigate={() => setMenuOpen(false)} />
            <div className="mt-6 flex items-center justify-between gap-2 border-t border-slate-800 px-3 pt-4 text-sm sm:hidden">
              <span className="text-slate-300">{user?.username} <span className="text-slate-500">· {user?.role}</span></span>
              <span className="flex gap-2">
                <NavLink to="/account" className="btn-secondary" onClick={() => setMenuOpen(false)}>Account</NavLink>
                <button type="button" className="btn-secondary" onClick={() => void signOut()}>Sign out</button>
              </span>
            </div>
          </div>
        )}

        {connection !== 'online' && (
          <div role="alert" className="border-b border-red-500/40 bg-red-500/15 px-4 py-2 text-sm text-red-100">
            {connection === 'offline'
              ? 'This computer is offline. Data shown may be out of date.'
              : 'The server is not answering. Data shown may be out of date; start it with scripts\\start.ps1.'}
          </div>
        )}
        <div className="border-b border-slate-800 px-4 py-2 lg:hidden"><ModelNotice /></div>

        <main id="main" className="mx-auto w-full max-w-7xl flex-1 px-4 py-6">
          {children ?? <Outlet />}
        </main>
      </div>
    </div>
  )
}
