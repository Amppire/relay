import { useEffect, useState } from 'react'
import { Plus, Trash2, Webhook as WebhookIcon } from 'lucide-react'
import { api, APIError } from '../lib/api'
import type { Webhook } from '../lib/types'
import { Modal } from './Modal'

export function WebhooksView() {
  const [hooks, setHooks] = useState<Webhook[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [showCreate, setShowCreate] = useState(false)

  const [url, setUrl] = useState('')
  const [events, setEvents] = useState('link.created, secret.consumed')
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

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault()
    setCreating(true)
    setError('')
    try {
      const eventList = events
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
      await api.createWebhook(url.trim(), eventList.length ? eventList : ['*'], secret.trim() || undefined)
      setUrl('')
      setSecret('')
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
          <h2 className="text-xl font-semibold text-zinc-100">Webhooks</h2>
          <p className="text-sm text-zinc-400">
            Receive HMAC-SHA256 signed event notifications (<code className="text-zinc-300">X-Relay-Signature</code>).
            Private and metadata IPs are blocked by SSRF protection.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setShowCreate(true)}
          className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-indigo-500 cursor-pointer"
        >
          <Plus className="h-4 w-4" />
          New webhook
        </button>
      </div>

      {error && (
        <div className="rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-3 text-xs text-red-300">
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
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="sm:col-span-2">
              <label className="mb-1 block text-xs font-medium text-zinc-400">Endpoint URL</label>
              <input
                type="url"
                required
                autoFocus
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://hooks.company.com/relay"
                className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-indigo-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-zinc-400">Events (comma-separated)</label>
              <input
                type="text"
                value={events}
                onChange={(e) => setEvents(e.target.value)}
                placeholder="link.created, secret.consumed, *"
                className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100 focus:border-indigo-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-zinc-400">
                Signing Secret (optional, auto-generated)
              </label>
              <input
                type="text"
                value={secret}
                onChange={(e) => setSecret(e.target.value)}
                placeholder="Leave blank to auto-generate"
                className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-indigo-500 focus:outline-none"
              />
            </div>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setShowCreate(false)}
              className="rounded-lg border border-zinc-800 px-3.5 py-2 text-xs font-medium text-zinc-300 hover:bg-zinc-800 cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={creating}
              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-4 py-2 text-xs font-medium text-white hover:bg-indigo-500 disabled:opacity-50 cursor-pointer"
            >
              <Plus className="h-3.5 w-3.5" />
              {creating ? 'Saving...' : 'Register webhook'}
            </button>
          </div>
        </form>
      </Modal>

      <div className="space-y-3">
        {loading ? (
          <div className="py-6 text-center text-sm text-zinc-500">Loading webhooks...</div>
        ) : hooks.length === 0 ? (
          <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 py-8 text-center text-sm text-zinc-500">
            No webhooks registered yet.
          </div>
        ) : (
          hooks.map((h) => (
            <div
              key={h.id}
              className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-zinc-800 bg-zinc-900/50 p-4"
            >
              <div className="space-y-1">
                <div className="flex items-center gap-2 font-mono text-xs text-zinc-100">
                  <WebhookIcon className="h-4 w-4 text-indigo-400" />
                  <span>{h.url}</span>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {h.events.map((ev) => (
                    <span
                      key={ev}
                      className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-[11px] text-zinc-300"
                    >
                      {ev}
                    </span>
                  ))}
                </div>
              </div>
              <button
                type="button"
                onClick={() => handleDelete(h.id)}
                className="rounded-md p-1.5 text-zinc-400 hover:bg-red-500/15 hover:text-red-400 cursor-pointer"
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
