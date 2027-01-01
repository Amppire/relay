import { useEffect, useState } from 'react'
import {
  FileCode2,
  Key,
  Link2,
  Lock,
  LogOut,
  ScrollText,
  Shield,
  ShieldCheck,
  Webhook,
} from 'lucide-react'
import { api } from './lib/api'
import type { User } from './lib/types'
import { AuthView } from './components/AuthView'
import { LinksView } from './components/LinksView'
import { PastesView } from './components/PastesView'
import { SecretsView } from './components/SecretsView'
import { PoliciesView } from './components/PoliciesView'
import { APIKeysView } from './components/APIKeysView'
import { WebhooksView } from './components/WebhooksView'
import { AuditView } from './components/AuditView'

type Section = 'links' | 'pastes' | 'secrets' | 'policies' | 'api-keys' | 'webhooks' | 'audit'

const NAV_ITEMS: { id: Section; label: string; icon: typeof Link2 }[] = [
  { id: 'links', label: 'Links', icon: Link2 },
  { id: 'pastes', label: 'Pastes', icon: FileCode2 },
  { id: 'secrets', label: 'Secrets', icon: Lock },
  { id: 'policies', label: 'Policies', icon: Shield },
  { id: 'api-keys', label: 'API Keys', icon: Key },
  { id: 'webhooks', label: 'Webhooks', icon: Webhook },
  { id: 'audit', label: 'Audit Log', icon: ScrollText },
]

export function App() {
  const [user, setUser] = useState<User | null>(null)
  const [checking, setChecking] = useState(true)
  const [section, setSection] = useState<Section>('links')

  useEffect(() => {
    api
      .me()
      .then((res) => setUser(res.user))
      .catch(() => setUser(null))
      .finally(() => setChecking(false))
  }, [])

  async function handleLogout() {
    try {
      await api.logout()
    } finally {
      setUser(null)
    }
  }

  if (checking) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-zinc-950 text-sm text-zinc-400">
        Verifying session...
      </div>
    )
  }

  if (!user) {
    return <AuthView onAuthenticated={(u) => setUser(u)} />
  }

  return (
    <div className="flex min-h-screen bg-zinc-950 text-zinc-100">
      {/* Sidebar */}
      <aside className="flex w-60 shrink-0 flex-col border-r border-zinc-800/80 bg-zinc-950">
        <div className="flex items-center gap-2.5 border-b border-zinc-800/80 px-5 py-4">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-indigo-500/30 bg-indigo-500/10 text-indigo-400">
            <ShieldCheck className="h-4 w-4" />
          </div>
          <div>
            <div className="text-sm font-semibold tracking-tight text-zinc-100">Relay</div>
            <div className="text-[11px] text-zinc-500">Management Console</div>
          </div>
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
                    ? 'bg-indigo-500/15 text-indigo-300'
                    : 'text-zinc-400 hover:bg-zinc-900 hover:text-zinc-200'
                }`}
              >
                <Icon className="h-4 w-4" />
                {item.label}
              </button>
            )
          })}
        </nav>

        <div className="border-t border-zinc-800/80 p-3">
          <div className="mb-2 truncate px-2 text-xs text-zinc-400">
            <div className="truncate font-medium text-zinc-200">{user.name}</div>
            <div className="truncate text-[11px] text-zinc-500">{user.email}</div>
          </div>
          <button
            type="button"
            onClick={handleLogout}
            className="flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-xs font-medium text-zinc-400 transition hover:bg-zinc-900 hover:text-red-300 cursor-pointer"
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
          {section === 'policies' && <PoliciesView />}
          {section === 'api-keys' && <APIKeysView />}
          {section === 'webhooks' && <WebhooksView />}
          {section === 'audit' && <AuditView />}
        </div>
      </main>
    </div>
  )
}
