import { useEffect, useState } from 'react'
import { RefreshCw, ScrollText } from 'lucide-react'
import { api, APIError } from '../lib/api'
import type { AuditEvent } from '../lib/types'

export function AuditView() {
  const [events, setEvents] = useState<AuditEvent[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  async function load() {
    setLoading(true)
    setError('')
    try {
      setEvents(await api.listAuditLogs())
    } catch (err) {
      setError(err instanceof APIError ? err.message : 'Failed to load audit log')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [])

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-100">Audit Log</h2>
          <p className="text-sm text-slate-600 dark:text-slate-300">Append-only governance trail for this workspace.</p>
        </div>
        <button
          type="button"
          onClick={load}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 shadow-2xs hover:bg-slate-50 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700 cursor-pointer"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      {error && (
        <div className="rounded-xl border border-red-300 bg-red-50 px-4 py-3 text-xs text-red-700 dark:border-red-500/40 dark:bg-red-500/15 dark:text-red-200">
          {error}
        </div>
      )}

      <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-xs dark:border-slate-700 dark:bg-slate-800">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 bg-slate-100/80 text-xs uppercase tracking-wider text-slate-600 dark:border-slate-700 dark:bg-slate-800/80 dark:text-slate-300">
              <tr>
                <th className="px-4 py-3">Timestamp</th>
                <th className="px-4 py-3">Action</th>
                <th className="px-4 py-3">Actor</th>
                <th className="px-4 py-3">Metadata</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-700/80">
              {loading ? (
                <tr>
                  <td colSpan={4} className="px-4 py-8 text-center text-slate-500 dark:text-slate-400">
                    Loading audit events...
                  </td>
                </tr>
              ) : events.length === 0 ? (
                <tr>
                  <td colSpan={4} className="px-4 py-8 text-center text-slate-500 dark:text-slate-400">
                    No audit events recorded yet.
                  </td>
                </tr>
              ) : (
                events.map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-50 dark:hover:bg-slate-700/40">
                    <td className="whitespace-nowrap px-4 py-3 text-xs text-slate-500 dark:text-slate-400">
                      {new Date(ev.created_at).toLocaleString()}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-xs font-medium text-indigo-700 dark:text-indigo-300">
                      <div className="flex items-center gap-1.5">
                        <ScrollText className="h-3.5 w-3.5 text-slate-400" />
                        {ev.action}
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-xs text-slate-700 dark:text-slate-200">
                      <div className="flex items-center gap-2">
                        <span className="rounded border border-slate-200 bg-slate-100 px-1.5 py-0.5 text-[11px] font-medium dark:border-slate-600 dark:bg-slate-700">
                          {ev.actor_type}
                        </span>
                        {ev.actor_name || ev.actor_email ? (
                          <div className="leading-tight">
                            {ev.actor_name && (
                              <div className="font-medium text-slate-900 dark:text-slate-100">{ev.actor_name}</div>
                            )}
                            {ev.actor_email && (
                              <div className="text-[11px] text-slate-500 dark:text-slate-400">{ev.actor_email}</div>
                            )}
                          </div>
                        ) : ev.actor_id ? (
                          <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                            {ev.actor_id.slice(0, 8)}…
                          </span>
                        ) : null}
                      </div>
                    </td>
                    <td className="max-w-md truncate px-4 py-3 font-mono text-xs text-slate-600 dark:text-slate-300">
                      {ev.metadata ? JSON.stringify(ev.metadata) : '—'}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
