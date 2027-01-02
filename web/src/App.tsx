import { useEffect, useState } from 'react'
import {
  FileCode2,
  FileLock2,
  Globe,
  Inbox,
  Key,
  Link2,
  Lock,
  LogOut,
  Moon,
  ScrollText,
  Shield,
  ShieldCheck,
  Sun,
  Users,
  Webhook,
} from 'lucide-react'
import { api } from './lib/api'
import { useTheme } from './lib/theme'
import type { User } from './lib/types'
import { AuthView } from './components/AuthView'
import { LinksView } from './components/LinksView'
import { PastesView } from './components/PastesView'
import { SecretsView } from './components/SecretsView'
import { FilesView } from './components/FilesView'
import { RequestsView } from './components/RequestsView'
import { PoliciesView } from './components/PoliciesView'
import { APIKeysView } from './components/APIKeysView'
import { WebhooksView } from './components/WebhooksView'
import { TeamView } from './components/TeamView'
import { DomainsView } from './components/DomainsView'
import { AuditView } from './components/AuditView'
import { PublicSecretView } from './components/PublicSecretView'
import { PublicRequestView } from './components/PublicRequestView'

type Section =
  | 'links'
  | 'pastes'
  | 'secrets'
  | 'files'
  | 'requests'
  | 'policies'
  | 'api-keys'
  | 'webhooks'
  | 'team'
  | 'domains'
  | 'audit'

const NAV_ITEMS: { id: Section; label: string; icon: typeof Link2 }[] = [
  { id: 'links', label: 'Links', icon: Link2 },
  { id: 'pastes', label: 'Pastes', icon: FileCode2 },
  { id: 'secrets', label: 'Secrets', icon: Lock },
  { id: 'files', label: 'Files', icon: FileLock2 },
  { id: 'requests', label: 'Requests', icon: Inbox },
  { id: 'policies', label: 'Policies', icon: Shield },
  { id: 'api-keys', label: 'API Keys', icon: Key },
  { id: 'webhooks', label: 'Webhooks', icon: Webhook },
  { id: 'team', label: 'Team', icon: Users },
  { id: 'domains', label: 'Domains', icon: Globe },
  { id: 'audit', label: 'Audit Log', icon: ScrollText },
]

export function App() {
  const { theme, toggleTheme } = useTheme()
  const [user, setUser] = useState<User | null>(null)
  const [checking, setChecking] = useState(true)
  const [section, setSection] = useState<Section>('links')

  // Public unauthenticated routes for zero-knowledge secret viewing & request fulfillment
  const path = window.location.pathname
  const secretMatch = path.match(/^\/s\/([^/]+)\/?$/)
  const requestMatch = path.match(/^\/r\/([^/]+)\/?$/)

  useEffect(() => {
    if (secretMatch || requestMatch) {
      setChecking(false)
      return
    }
    api
      .me()
      .then((res) => setUser(res.user))
      .catch(() => setUser(null))
      .finally(() => setChecking(false))
  }, [])

  if (secretMatch) {
    return (
      <PublicSecretView
        slug={decodeURIComponent(secretMatch[1])}
        theme={theme}
        onToggleTheme={toggleTheme}
      />
    )
  }

  if (requestMatch) {
    return (
      <PublicRequestView
        slug={decodeURIComponent(requestMatch[1])}
        theme={theme}
        onToggleTheme={toggleTheme}
      />
    )
  }

  async function handleLogout() {
    try {
      await api.logout()
    } finally {
      setUser(null)
    }
  }

  if (checking) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-50 text-sm text-slate-600 dark:bg-slate-900 dark:text-slate-300">
        Verifying session...
      </div>
    )
  }

  if (!user) {
    return <AuthView theme={theme} onToggleTheme={toggleTheme} onAuthenticated={(u) => setUser(u)} />
  }

  return (
    <div className="flex min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-900 dark:text-slate-100">
      {/* Sidebar */}
      <aside className="flex w-60 shrink-0 flex-col border-r border-slate-200 bg-white dark:border-slate-700/80 dark:bg-slate-800/90">
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-4 dark:border-slate-700/80">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-indigo-200 bg-indigo-50 text-indigo-600 dark:border-indigo-500/40 dark:bg-indigo-500/15 dark:text-indigo-400">
              <ShieldCheck className="h-4 w-4" />
            </div>
            <div>
              <div className="text-sm font-semibold tracking-tight text-slate-900 dark:text-slate-100">Relay</div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400">Management Console</div>
            </div>
          </div>
          <button
            type="button"
            onClick={toggleTheme}
            title={theme === 'light' ? 'Switch to dark mode' : 'Switch to light mode'}
            className="rounded-lg border border-slate-200 p-1.5 text-slate-600 transition hover:bg-slate-100 hover:text-slate-900 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-700 dark:hover:text-white cursor-pointer"
          >
            {theme === 'light' ? <Moon className="h-3.5 w-3.5" /> : <Sun className="h-3.5 w-3.5" />}
          </button>
        </div>

        <nav className="flex-1 space-y-1 p-3">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon
            const active = section === item.id
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setSection(item.id)}
                className={`flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium transition cursor-pointer ${
                  active
                    ? 'bg-indigo-50 text-indigo-700 dark:bg-indigo-500/20 dark:text-indigo-300'
                    : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-700/70 dark:hover:text-white'
                }`}
              >
                <Icon className="h-4 w-4" />
                {item.label}
              </button>
            )
          })}
        </nav>

        <div className="border-t border-slate-200 p-3 dark:border-slate-700/80">
          <div className="mb-2 truncate px-2 text-xs">
            <div className="truncate font-medium text-slate-800 dark:text-slate-100">{user.name}</div>
            <div className="truncate text-[11px] text-slate-500 dark:text-slate-400">{user.email}</div>
          </div>
          <button
            type="button"
            onClick={handleLogout}
            className="flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-xs font-medium text-slate-600 transition hover:bg-red-50 hover:text-red-700 dark:text-slate-300 dark:hover:bg-red-500/15 dark:hover:text-red-300 cursor-pointer"
          >
            <LogOut className="h-3.5 w-3.5" />
            Sign out
          </button>
        </div>
      </aside>

      {/* Main content */}
      <main className="flex-1 overflow-y-auto px-6 py-8 lg:px-10">
        <div className="mx-auto max-w-5xl">
          {section === 'links' && <LinksView />}
          {section === 'pastes' && <PastesView />}
          {section === 'secrets' && <SecretsView />}
          {section === 'files' && <FilesView />}
          {section === 'requests' && <RequestsView />}
          {section === 'policies' && <PoliciesView />}
          {section === 'api-keys' && <APIKeysView />}
          {section === 'webhooks' && <WebhooksView />}
          {section === 'team' && <TeamView />}
          {section === 'domains' && <DomainsView />}
          {section === 'audit' && <AuditView />}
        </div>
      </main>
    </div>
  )
}
