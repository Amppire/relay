import { useEffect, useMemo, useState } from 'react'
import { Check, Plus, Search, Trash2, Webhook as WebhookIcon, X } from 'lucide-react'
import { api, APIError } from '../lib/api'
import type { Webhook } from '../lib/types'
import { Modal } from './Modal'

interface EventOption {
  value: string
  category: string
  description: string
}

const WEBHOOK_EVENTS: EventOption[] = [
  { value: '*', category: 'Wildcard', description: 'Subscribe to all workspace events' },
  { value: 'link:*', category: 'Links', description: 'All link lifecycle and access events' },
  { value: 'link.created', category: 'Links', description: 'A new short link was created' },
  { value: 'link.accessed', category: 'Links', description: 'A short link was resolved/clicked' },
  { value: 'link.updated', category: 'Links', description: 'A link destination or limit was updated' },
  { value: 'link.deleted', category: 'Links', description: 'A link was deleted' },
  { value: 'secret:*', category: 'Secrets', description: 'All zero-knowledge secret events' },
  { value: 'secret.create', category: 'Secrets', description: 'An encrypted secret was stored' },
  { value: 'secret.read', category: 'Secrets', description: 'A secret payload was retrieved' },
  { value: 'secret.consumed', category: 'Secrets', description: 'A burn-after-read secret was destroyed' },
  { value: 'paste:*', category: 'Pastes', description: 'All paste events' },
  { value: 'paste.create', category: 'Pastes', description: 'A new paste was created' },
  { value: 'paste.read', category: 'Pastes', description: 'A paste was viewed' },
  { value: 'file:*', category: 'Files', description: 'All encrypted file transfer events' },
  { value: 'file.uploaded', category: 'Files', description: 'An encrypted file was uploaded' },
  { value: 'file.downloaded', category: 'Files', description: 'An encrypted file was downloaded' },
  { value: 'request:*', category: 'Requests', description: 'All asymmetric request portal events' },
  { value: 'request.created', category: 'Requests', description: 'A request portal was created' },
  { value: 'request.fulfilled', category: 'Requests', description: 'A recipient submitted an encrypted payload' },
  { value: 'policy:*', category: 'Policies', description: 'All access policy events' },
  { value: 'policy.create', category: 'Policies', description: 'An access policy was created' },
  { value: 'policy.delete', category: 'Policies', description: 'An access policy was deleted' },
  { value: 'policy.denied', category: 'Policies', description: 'An access attempt was blocked by policy' },
  { value: 'api_key:*', category: 'API Keys', description: 'All API key lifecycle events' },
  { value: 'api_key.create', category: 'API Keys', description: 'A new API key was minted' },
  { value: 'api_key.revoke', category: 'API Keys', description: 'An API key was revoked' },
]

const inputCls =
  'w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-indigo-600 focus:outline-none focus:ring-2 focus:ring-indigo-500/20 dark:border-slate-600 dark:bg-slate-900 dark:text-slate-100 dark:placeholder:text-slate-400'

export function WebhooksView() {
  const [hooks, setHooks] = useState<Webhook[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [showCreate, setShowCreate] = useState(false)

  const [url, setUrl] = useState('')
  const [selectedEvents, setSelectedEvents] = useState<string[]>(['link.created', 'secret.consumed'])
  const [eventQuery, setEventQuery] = useState('')
  const [secret, setSecret] = useState('')
  const [creating, setCreating] = useState(false)

  async function load() {
    setLoading(true)
    setError('')
    try {
      setHooks(await api.listWebhooks())
    } catch (err) {
      setError(err instanceof APIError ? err.message : 'Failed to load webhooks')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [])

  const filteredEvents = useMemo(() => {
    const q = eventQuery.trim().toLowerCase()
    if (!q) return WEBHOOK_EVENTS
    return WEBHOOK_EVENTS.filter(
      (ev) =>
        ev.value.toLowerCase().includes(q) ||
        ev.category.toLowerCase().includes(q) ||
        ev.description.toLowerCase().includes(q),
    )
  }, [eventQuery])

  const customCandidate = useMemo(() => {
    const q = eventQuery.trim()
    if (!q || q.includes(' ') || q.includes(',')) return ''
    const existsInList = WEBHOOK_EVENTS.some((e) => e.value.toLowerCase() === q.toLowerCase())
    const alreadySelected = selectedEvents.includes(q)
    return !existsInList && !alreadySelected ? q : ''
  }, [eventQuery, selectedEvents])

  function toggleEvent(value: string) {
    setSelectedEvents((prev) =>
      prev.includes(value) ? prev.filter((v) => v !== value) : [...prev, value],
    )
  }

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault()
    if (selectedEvents.length === 0) return
    setCreating(true)
    setError('')
    try {
      await api.createWebhook(url.trim(), selectedEvents, secret.trim() || undefined)
      setUrl('')
      setSecret('')
      setEventQuery('')
      setSelectedEvents(['link.created', 'secret.consumed'])
      setShowCreate(false)
      await load()
    } catch (err) {
      setError(err instanceof APIError ? err.message : 'Failed to register webhook')
    } finally {
      setCreating(false)
    }
  }

  async function handleDelete(id: string) {
    try {
      await api.deleteWebhook(id)
      setHooks((prev) => prev.filter((h) => h.id !== id))
    } catch (err) {
      setError(err instanceof APIError ? err.message : 'Failed to delete webhook')
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-100">Webhooks</h2>
          <p className="text-sm text-slate-600 dark:text-slate-300">
            Receive HMAC-SHA256 signed event notifications (
            <code className="font-mono text-slate-800 dark:text-slate-200">X-Relay-Signature</code>). Private and
            metadata IPs are blocked by SSRF protection.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setShowCreate(true)}
          className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-medium text-white shadow-xs hover:bg-indigo-700 cursor-pointer"
        >
          <Plus className="h-4 w-4" />
          New webhook
        </button>
      </div>

      {error && (
        <div className="rounded-xl border border-red-300 bg-red-50 px-4 py-3 text-xs text-red-700 dark:border-red-500/40 dark:bg-red-500/15 dark:text-red-200">
          {error}
        </div>
      )}

      <Modal
        open={showCreate}
        title="Register Webhook Endpoint"
        subtitle="Payloads are signed with HMAC-SHA256 in the X-Relay-Signature header."
        onClose={() => setShowCreate(false)}
      >
        <form onSubmit={handleCreate} className="space-y-4">
          <div className="space-y-4">
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">Endpoint URL</label>
              <input
                type="url"
                required
                autoFocus
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://hooks.company.com/relay"
                className={inputCls}
              />
            </div>

            <div>
              <div className="mb-1 flex items-center justify-between">
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Events ({selectedEvents.length} selected)
                </label>
                {selectedEvents.length > 0 && (
                  <button
                    type="button"
                    onClick={() => setSelectedEvents([])}
                    className="text-[11px] font-medium text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200 cursor-pointer"
                  >
                    Clear all
                  </button>
                )}
              </div>

              {selectedEvents.length > 0 && (
                <div className="mb-2 flex flex-wrap gap-1.5">
                  {selectedEvents.map((ev) => (
                    <span
                      key={ev}
                      className="inline-flex items-center gap-1 rounded-md border border-indigo-200 bg-indigo-50 px-2 py-0.5 font-mono text-xs text-indigo-700 dark:border-indigo-500/40 dark:bg-indigo-500/20 dark:text-indigo-200"
                    >
                      {ev}
                      <button
                        type="button"
                        onClick={() => toggleEvent(ev)}
                        aria-label={`Remove ${ev}`}
                        className="rounded hover:bg-indigo-200/60 dark:hover:bg-indigo-500/30 cursor-pointer"
                      >
                        <X className="h-3 w-3" />
                      </button>
                    </span>
                  ))}
                </div>
              )}

              <div className="overflow-hidden rounded-lg border border-slate-300 bg-white dark:border-slate-600 dark:bg-slate-900">
                <div className="relative border-b border-slate-200 dark:border-slate-700">
                  <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-slate-400" />
                  <input
                    type="text"
                    value={eventQuery}
                    onChange={(e) => setEventQuery(e.target.value)}
                    placeholder="Search events (e.g. link, secret, policy, *)..."
                    className="w-full bg-transparent py-2 pl-8 pr-3 text-xs text-slate-900 placeholder:text-slate-400 focus:outline-none dark:text-slate-100"
                  />
                </div>
                <div className="max-h-48 divide-y divide-slate-100 overflow-y-auto dark:divide-slate-800">
                  {filteredEvents.map((ev) => {
                    const selected = selectedEvents.includes(ev.value)
                    return (
                      <button
                        key={ev.value}
                        type="button"
                        onClick={() => toggleEvent(ev.value)}
                        className={`flex w-full items-center justify-between gap-3 px-3 py-2 text-left transition cursor-pointer ${
                          selected
                            ? 'bg-indigo-50/80 dark:bg-indigo-500/15'
                            : 'hover:bg-slate-50 dark:hover:bg-slate-800/80'
                        }`}
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-xs font-medium text-slate-900 dark:text-slate-100">
                              {ev.value}
                            </span>
                            <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] font-medium text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                              {ev.category}
                            </span>
                          </div>
                          <p className="truncate text-[11px] text-slate-500 dark:text-slate-400">
                            {ev.description}
                          </p>
                        </div>
                        <span
                          className={`flex h-4 w-4 shrink-0 items-center justify-center rounded border ${
                            selected
                              ? 'border-indigo-600 bg-indigo-600 text-white'
                              : 'border-slate-300 dark:border-slate-600'
                          }`}
                        >
                          {selected && <Check className="h-3 w-3" />}
                        </span>
                      </button>
                    )
                  })}
                  {customCandidate && (
                    <button
                      type="button"
                      onClick={() => {
                        toggleEvent(customCandidate)
                        setEventQuery('')
                      }}
                      className="flex w-full items-center gap-2 px-3 py-2 text-left text-xs font-medium text-indigo-700 hover:bg-indigo-50 dark:text-indigo-300 dark:hover:bg-indigo-500/15 cursor-pointer"
                    >
                      <Plus className="h-3.5 w-3.5" />
                      Add custom event <code className="font-mono">{customCandidate}</code>
                    </button>
                  )}
                  {filteredEvents.length === 0 && !customCandidate && (
                    <div className="px-3 py-4 text-center text-xs text-slate-500 dark:text-slate-400">
                      No matching events.
                    </div>
                  )}
                </div>
              </div>
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
                Signing Secret (optional, auto-generated)
              </label>
              <input
                type="text"
                value={secret}
                onChange={(e) => setSecret(e.target.value)}
                placeholder="Leave blank to auto-generate"
                className={inputCls}
              />
            </div>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setShowCreate(false)}
              className="rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-600 dark:bg-slate-700 dark:text-slate-200 dark:hover:bg-slate-600 cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={creating || selectedEvents.length === 0}
              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-4 py-2 text-xs font-medium text-white hover:bg-indigo-700 disabled:opacity-50 cursor-pointer"
            >
              <Plus className="h-3.5 w-3.5" />
              {creating ? 'Saving...' : 'Register webhook'}
            </button>
          </div>
        </form>
      </Modal>

      <div className="space-y-3">
        {loading ? (
          <div className="py-6 text-center text-sm text-slate-500 dark:text-slate-400">Loading webhooks...</div>
        ) : hooks.length === 0 ? (
          <div className="rounded-xl border border-slate-200 bg-white py-8 text-center text-sm text-slate-500 shadow-xs dark:border-slate-700 dark:bg-slate-800 dark:text-slate-400">
            No webhooks registered yet.
          </div>
        ) : (
          hooks.map((h) => (
            <div
              key={h.id}
              className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-200 bg-white p-4 shadow-xs dark:border-slate-700 dark:bg-slate-800"
            >
              <div className="space-y-1">
                <div className="flex items-center gap-2 font-mono text-xs font-medium text-slate-900 dark:text-slate-100">
                  <WebhookIcon className="h-4 w-4 text-indigo-600 dark:text-indigo-400" />
                  <span>{h.url}</span>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {h.events.map((ev) => (
                    <span
                      key={ev}
                      className="rounded border border-slate-200 bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] text-slate-700 dark:border-slate-600 dark:bg-slate-700 dark:text-slate-200"
                    >
                      {ev}
                    </span>
                  ))}
                </div>
              </div>
              <button
                type="button"
                onClick={() => handleDelete(h.id)}
                className="rounded-md p-1.5 text-slate-500 hover:bg-red-50 hover:text-red-600 dark:text-slate-300 dark:hover:bg-red-500/20 dark:hover:text-red-300 cursor-pointer"
                title="Delete webhook"
              >
                <Trash2 className="h-4 w-4" />
              </button>
            </div>
          ))
        )}
      </div>
    </div>
  )
}
