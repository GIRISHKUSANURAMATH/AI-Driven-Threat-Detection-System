import type { ReactNode } from 'react'
import { BrowserRouter, Link, Navigate, Route, Routes } from 'react-router-dom'
import { hasRole, useAuth, AuthProvider } from './auth/AuthContext'
import { Layout } from './components/Layout'
import { EmptyState, Spinner } from './components/ui'
import { AccountPage, ForcedPasswordChangePage } from './pages/AccountPage'
import { AccountsPage, AuditPage } from './pages/AdminPages'
import { AlertDetailPage } from './pages/AlertDetailPage'
import { AlertsPage } from './pages/AlertsPage'
import { DashboardPage } from './pages/DashboardPage'
import { LoginPage } from './pages/LoginPage'
import { ModelPage } from './pages/ModelPage'
import { RunDetailPage } from './pages/RunDetailPage'
import { RunsPage } from './pages/RunsPage'
import { SystemPage } from './pages/SystemPage'

function AdminOnly({ children }: { children: ReactNode }) {
  const { user } = useAuth()
  return hasRole(user, 'admin') ? <>{children}</> : <EmptyState title="Administrators only" />
}

function NotFound() {
  return <EmptyState title="Page not found"><Link className="link" to="/">Go to the overview</Link></EmptyState>
}

export function AppRoutes() {
  const { status, user } = useAuth()
  if (status === 'checking') return <div className="p-8"><Spinner label="Restoring your session…" /></div>
  if (status === 'signed-out' || !user) return <LoginPage />
  if (user.must_change_password) return <ForcedPasswordChangePage />
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<DashboardPage />} />
        <Route path="alerts" element={<AlertsPage />} />
        <Route path="alerts/:alertId" element={<AlertDetailPage />} />
        <Route path="runs" element={<RunsPage />} />
        <Route path="runs/:runId" element={<RunDetailPage />} />
        <Route path="model" element={<ModelPage />} />
        <Route path="account" element={<AccountPage />} />
        <Route path="admin/system" element={<AdminOnly><SystemPage /></AdminOnly>} />
        <Route path="admin/audit" element={<AdminOnly><AuditPage /></AdminOnly>} />
        <Route path="admin/users" element={<AdminOnly><AccountsPage /></AdminOnly>} />
        <Route path="login" element={<Navigate to="/" replace />} />
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
  )
}

export default function App() {
  return (
    <BrowserRouter>
      <AuthProvider><AppRoutes /></AuthProvider>
    </BrowserRouter>
  )
}
