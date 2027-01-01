import { useEffect, useMemo, useState } from 'react'
import {
  BarChart3,
  ExternalLink,
  Link2,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Trash2,
} from 'lucide-react'
import { api, APIError, getAPIBaseURL } from '../lib/api'
import type { LinkItem, LinkStats, Policy } from '../lib/types'
import { CopyButton } from './CopyButton'
import { Modal } from './Modal'

export function LinksView() {
  const [links, setLinks] = useState<LinkItem[]>([])
  const [policies, setPolicies] = useState<Policy[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [query, setQuery] = useState('')

  // Create form
  const [showCreate, setShowCreate] = useState(false)
  const [destination, setDestination] = useState('')
  const [slug, setSlug] = useState('')
  const [maxAccesses, setMaxAccesses] = useState('')
  const [expiresHours, setExpiresHours] = useState('')
  const [policyId, setPolicyId] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [createdURL, setCreatedURL] = useState('')

  // Edit modal
  const [editing, setEditing] = useState<LinkItem | null>(null)
  const [editDest, setEditDest] = useState('')
  const [editMax, setEditMax] = useState('')

  // Stats modal
  const [statsLink, setStatsLink] = useState<LinkItem | null>(null)
  const [stats, setStats] = useState<LinkStats | null>(null)
  const [statsLoading, setStatsLoading] = useState(false)

  async function load() {
    setLoading(true)
    setError('')
    try {
      const [linkList, policyList] = await Promise.all([
        api.listLinks(),
        api.listPolicies().catch(() => [] as Policy[]),
      ])
      setLinks(linkList)
      setPolicies(policyList)
    } catch (err) {
      setError(err instanceof APIError ? err.message : 'Failed to load links')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [])

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return links
    return links.filter(
      (l) =>
        l.slug.toLowerCase().includes(q) ||
        (l.destination_url || '').toLowerCase().includes(q) ||
        l.type.toLowerCase().includes(q),
    )
  }, [links, query])

  function publicURL(item: LinkItem): string {
    const base = getAPIBaseURL() || window.location.origin
    if (item.type === 'paste') return `${base}/p/${item.slug}`
    if (item.type === 'file') return `${base}/f/${item.slug}`
    if (item.type === 'secret') return `${base}/s/${item.slug}`
    return `${base}/${item.slug}`
  }

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault()
    setSubmitting(true)
    setError('')
    setCreatedURL('')
    try {
      const expiresAt = expiresHours
        ? new Date(Date.now() + Number(expiresHours) * 3600 * 1000).toISOString()
        : undefined
      const resp = await api.createLink({
        destination_url: destination.trim(),
        slug: slug.trim() || undefined,
        max_accesses: maxAccesses ? Number(maxAccesses) : undefined,
        expires_at: expiresAt,
        policy_id: policyId || undefined,
        preserve_query: true,
      })
      setCreatedURL(resp.url)
      setDestination('')
      setSlug('')
      setMaxAccesses('')
      setExpiresHours('')
      setPolicyId('')
      setShowCreate(false)
      await load()
    } catch (err) {
      setError(err instanceof APIError ? err.message : 'Failed to create link')
    } finally {
      setSubmitting(false)
    }
  }

  async function handleToggleEnabled(item: LinkItem) {
    try {
      const updated = await api.updateLink(item.link_id, { enabled: !item.enabled })
      setLinks((prev) => prev.map((l) => (l.link_id === item.link_id ? updated : l)))
    } catch (err) {
      setError(err instanceof APIError ? err.message : 'Failed to update link')
    }
  }

  async function handleSaveEdit(e: React.FormEvent) {
    e.preventDefault()
    if (!editing) return
    try {
      const updated = await api.updateLink(editing.link_id, {
        destination_url: editing.type === 'redirect' ? editDest.trim() : undefined,
        max_accesses: editMax ? Number(editMax) : undefined,
        clear_max_accesses: !editMax && editing.max_accesses != null,
      })
      setLinks((prev) => prev.map((l) => (l.link_id === editing.link_id ? updated : l)))
      setEditing(null)
    } catch (err) {
      setError(err instanceof APIError ? err.message : 'Failed to save changes')
    }
  }

  async function handleDelete(item: LinkItem) {
    try {
      await api.deleteLink(item.link_id)
      setLinks((prev) => prev.filter((l) => l.link_id !== item.link_id))
    } catch (err) {
      setError(err instanceof APIError ? err.message : 'Failed to delete link')
    }
  }

  async function openStats(item: LinkItem) {
    setStatsLink(item)
    setStats(null)
    setStatsLoading(true)
    try {
      const data = await api.getLinkStats(item.link_id)
      setStats(data)
    } catch (err) {
      setError(err instanceof APIError ? err.message : 'Failed to load stats')
      setStatsLink(null)
    } finally {
      setStatsLoading(false)
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-zinc-100">Links & Resources</h2>
          <p className="text-sm text-zinc-400">
            Manage short URLs, pastes, secrets, and encrypted shares in this workspace.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={load}
            className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs font-medium text-zinc-300 hover:bg-zinc-800 cursor-pointer"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
          <button
            type="button"
            onClick={() => setShowCreate(true)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-indigo-500 cursor-pointer"
          >
            <Plus className="h-4 w-4" />
            New short link
          </button>
        </div>
      </div>

      {createdURL && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-200">
          <div className="flex items-center gap-2">
            <Link2 className="h-4 w-4 text-emerald-400" />
            <span>Created:</span>
            <code className="rounded bg-zinc-950/60 px-2 py-0.5 text-xs text-emerald-300">{createdURL}</code>
          </div>
          <CopyButton value={createdURL} label="Copy URL" />
        </div>
      )}

      {error && (
        <div className="rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-3 text-xs text-red-300">
          {error}
        </div>
      )}

      <Modal
        open={showCreate}
        title="Create Short Redirect Link"
        subtitle="Shorten a destination URL with optional custom slug, policy, and lifecycle limits."
        onClose={() => setShowCreate(false)}
      >
        <form onSubmit={handleCreate} className="space-y-4">
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="sm:col-span-2">
              <label className="mb-1 block text-xs font-medium text-zinc-400">Destination URL</label>
              <input
                type="url"
                required
                autoFocus
                value={destination}
                onChange={(e) => setDestination(e.target.value)}
                placeholder="https://docs.example.com/launch"
                className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-indigo-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-zinc-400">Custom Slug (optional)</label>
              <input
                type="text"
                value={slug}
                onChange={(e) => setSlug(e.target.value)}
                placeholder="q1-roadmap"
                className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-indigo-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-zinc-400">Access Policy (optional)</label>
              <select
                value={policyId}
                onChange={(e) => setPolicyId(e.target.value)}
                className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 focus:border-indigo-500 focus:outline-none"
              >
                <option value="">None (public)</option>
                {policies.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-zinc-400">Max Clicks (optional)</label>
              <input
                type="number"
                min={1}
                value={maxAccesses}
                onChange={(e) => setMaxAccesses(e.target.value)}
                placeholder="Unlimited"
                className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-indigo-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-zinc-400">Expires In (hours, optional)</label>
              <input
                type="number"
                min={1}
                value={expiresHours}
                onChange={(e) => setExpiresHours(e.target.value)}
                placeholder="Never"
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
              disabled={submitting}
              className="rounded-lg bg-indigo-600 px-4 py-2 text-xs font-medium text-white hover:bg-indigo-500 disabled:opacity-50 cursor-pointer"
            >
              {submitting ? 'Creating...' : 'Create link'}
            </button>
          </div>
        </form>
      </Modal>

      <div className="relative">
        <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-zinc-500" />
        <input
          type="text"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Filter by slug, destination, or type..."
          className="w-full rounded-lg border border-zinc-800 bg-zinc-900/60 py-2 pl-9 pr-3 text-sm text-zinc-100 placeholder:text-zinc-500 focus:border-indigo-500 focus:outline-none"
        />
      </div>

      <div className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/50">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-zinc-800 bg-zinc-900/90 text-xs uppercase tracking-wider text-zinc-400">
              <tr>
                <th className="px-4 py-3">Slug</th>
                <th className="px-4 py-3">Type</th>
                <th className="px-4 py-3">Destination</th>
                <th className="px-4 py-3">Clicks</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/70">
              {loading ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-zinc-500">
                    Loading links...
                  </td>
                </tr>
              ) : filtered.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-zinc-500">
                    No links found. Create your first short link above.
                  </td>
                </tr>
              ) : (
                filtered.map((item) => (
                  <tr key={item.link_id} className="hover:bg-zinc-800/30">
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-xs text-indigo-300">
                      <div className="flex items-center gap-2">
                        <span>/{item.slug}</span>
                        <CopyButton value={publicURL(item)} />
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3">
                      <span className="rounded-md border border-zinc-700 bg-zinc-800 px-2 py-0.5 text-xs capitalize text-zinc-300">
                        {item.type}
                      </span>
                    </td>
                    <td className="max-w-xs truncate px-4 py-3 text-xs text-zinc-300">
                      {item.destination_url ? (
                        <a
                          href={item.destination_url}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1 hover:text-indigo-300"
                        >
                          <span className="truncate">{item.destination_url}</span>
                          <ExternalLink className="h-3 w-3 shrink-0 text-zinc-500" />
                        </a>
                      ) : (
                        <span className="text-zinc-500">—</span>
                      )}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-xs text-zinc-300">
                      {item.access_count}
                      {item.max_accesses ? <span className="text-zinc-500"> / {item.max_accesses}</span> : null}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3">
                      <button
                        type="button"
                        onClick={() => handleToggleEnabled(item)}
                        className={`rounded-full px-2.5 py-0.5 text-xs font-medium cursor-pointer ${
                          item.enabled
                            ? 'bg-emerald-500/15 text-emerald-300 hover:bg-emerald-500/25'
                            : 'bg-zinc-800 text-zinc-400 hover:bg-zinc-700'
                        }`}
                      >
                        {item.enabled ? 'Active' : 'Disabled'}
                      </button>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-right">
                      <div className="inline-flex items-center gap-1">
                        <button
                          type="button"
                          title="Analytics"
                          onClick={() => openStats(item)}
                          className="rounded-md p-1.5 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100 cursor-pointer"
                        >
                          <BarChart3 className="h-4 w-4" />
                        </button>
                        <button
                          type="button"
                          title="Edit"
                          onClick={() => {
                            setEditing(item)
                            setEditDest(item.destination_url || '')
                            setEditMax(item.max_accesses ? String(item.max_accesses) : '')
                          }}
                          className="rounded-md p-1.5 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100 cursor-pointer"
                        >
                          <Pencil className="h-4 w-4" />
                        </button>
                        <button
                          type="button"
                          title="Delete"
                          onClick={() => handleDelete(item)}
                          className="rounded-md p-1.5 text-zinc-400 hover:bg-red-500/15 hover:text-red-400 cursor-pointer"
                        >
                          <Trash2 className="h-4 w-4" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Edit Modal */}
      <Modal
        open={Boolean(editing)}
        title={editing ? `Edit /${editing.slug}` : ''}
        maxWidth="md"
        onClose={() => setEditing(null)}
      >
        {editing && (
          <form onSubmit={handleSaveEdit} className="space-y-4">
            {editing.type === 'redirect' && (
              <div>
                <label className="mb-1 block text-xs font-medium text-zinc-400">Destination URL</label>
                <input
                  type="url"
                  required
                  value={editDest}
                  onChange={(e) => setEditDest(e.target.value)}
                  className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 focus:border-indigo-500 focus:outline-none"
                />
              </div>
            )}
            <div>
              <label className="mb-1 block text-xs font-medium text-zinc-400">
                Max Clicks (leave blank for unlimited)
              </label>
              <input
                type="number"
                min={1}
                value={editMax}
                onChange={(e) => setEditMax(e.target.value)}
                className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 focus:border-indigo-500 focus:outline-none"
              />
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setEditing(null)}
                className="rounded-lg border border-zinc-800 px-3.5 py-2 text-xs font-medium text-zinc-300 hover:bg-zinc-800 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="rounded-lg bg-indigo-600 px-4 py-2 text-xs font-medium text-white hover:bg-indigo-500 cursor-pointer"
              >
                Save changes
              </button>
            </div>
          </form>
        )}
      </Modal>

      {/* Analytics Modal */}
      <Modal
        open={Boolean(statsLink)}
        title={statsLink ? `Analytics for /${statsLink.slug}` : ''}
        subtitle={statsLink ? statsLink.destination_url || statsLink.type : undefined}
        maxWidth="2xl"
        onClose={() => setStatsLink(null)}
      >
        {statsLoading || !stats ? (
          <div className="py-10 text-center text-sm text-zinc-400">Loading analytics...</div>
        ) : (
          <div className="space-y-5">
            <div className="grid grid-cols-3 gap-3">
              <div className="rounded-xl border border-zinc-800 bg-zinc-950/70 p-4">
                <div className="text-xs text-zinc-400">Total Clicks</div>
                <div className="mt-1 text-2xl font-semibold text-zinc-100">{stats.total_clicks}</div>
              </div>
              <div className="rounded-xl border border-zinc-800 bg-zinc-950/70 p-4">
                <div className="text-xs text-zinc-400">Top Referer</div>
                <div className="mt-1 truncate text-sm font-medium text-zinc-200">
                  {stats.top_referers[0]?.key || 'direct'}
                </div>
              </div>
              <div className="rounded-xl border border-zinc-800 bg-zinc-950/70 p-4">
                <div className="text-xs text-zinc-400">Recent Events</div>
                <div className="mt-1 text-2xl font-semibold text-zinc-100">{stats.recent_events.length}</div>
              </div>
            </div>

            {stats.top_referers.length > 0 && (
              <div>
                <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-zinc-400">Referers</h4>
                <div className="space-y-1.5">
                  {stats.top_referers.map((b) => (
                    <div
                      key={b.key}
                      className="flex items-center justify-between rounded-lg bg-zinc-950/70 px-3 py-1.5 text-xs"
                    >
                      <span className="truncate text-zinc-300">{b.key}</span>
                      <span className="font-mono text-indigo-300">{b.count}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div>
              <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-zinc-400">Recent Accesses</h4>
              {stats.recent_events.length === 0 ? (
                <p className="text-xs text-zinc-500">No recorded click events yet.</p>
              ) : (
                <div className="max-h-48 overflow-y-auto rounded-lg border border-zinc-800 bg-zinc-950/70">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-zinc-800 text-zinc-500">
                      <tr>
                        <th className="px-3 py-2">Time</th>
                        <th className="px-3 py-2">IP (anonymized)</th>
                        <th className="px-3 py-2">Referer</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-zinc-800/60 text-zinc-300">
                      {stats.recent_events.slice(0, 15).map((ev) => (
                        <tr key={ev.id}>
                          <td className="whitespace-nowrap px-3 py-1.5 text-zinc-400">
                            {new Date(ev.timestamp).toLocaleString()}
                          </td>
                          <td className="px-3 py-1.5 font-mono">{ev.ip || '—'}</td>
                          <td className="max-w-xs truncate px-3 py-1.5">{ev.referer || 'direct'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>
        )}
      </Modal>
    </div>
  )
}
