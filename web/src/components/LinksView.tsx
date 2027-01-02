import { useEffect, useMemo, useState } from 'react'
import {
  BarChart3,
  ChevronDown,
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

const inputCls =
  'w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-indigo-600 focus:outline-none focus:ring-2 focus:ring-indigo-500/20 dark:border-slate-600 dark:bg-slate-900 dark:text-slate-100 dark:placeholder:text-slate-400'

export function LinksView() {
  const [links, setLinks] = useState<LinkItem[]>([])
  const [policies, setPolicies] = useState<Policy[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [query, setQuery] = useState('')

  // Create form
  const [showCreate, setShowCreate] = useState(false)
  const [showAdvanced, setShowAdvanced] = useState(false)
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
    const onFocus = () => {
      load()
    }
    window.addEventListener('focus', onFocus)
    return () => window.removeEventListener('focus', onFocus)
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
    // Secret viewer (/s/:slug) and request drop (/r/:slug) are served by the web UI SPA
    if (item.type === 'secret') return `${window.location.origin}/s/${item.slug}`
    if (item.type === 'request') return `${window.location.origin}/r/${item.slug}`

    if (item.url) return item.url

    const defaultBackend =
      window.location.port === '3000'
        ? `${window.location.protocol}//${window.location.hostname}:8080`
        : window.location.origin
    const base = getAPIBaseURL() || defaultBackend
    if (item.type === 'paste') return `${base}/p/${item.slug}`
    if (item.type === 'file') return `${base}/f/${item.slug}`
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
      setShowAdvanced(false)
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
      setLinks((prev) =>
        prev.map((l) => (l.link_id === item.link_id ? { ...l, access_count: data.total_clicks } : l)),
      )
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
          <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-100">Links & Resources</h2>
          <p className="text-sm text-slate-600 dark:text-slate-300">
            Manage short URLs, pastes, secrets, and encrypted shares in this workspace.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={load}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 shadow-2xs hover:bg-slate-50 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700 cursor-pointer"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
          <button
            type="button"
            onClick={() => setShowCreate(true)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-medium text-white shadow-xs hover:bg-indigo-700 cursor-pointer"
          >
            <Plus className="h-4 w-4" />
            New short link
          </button>
        </div>
      </div>

      {createdURL && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-emerald-300 bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:border-emerald-500/40 dark:bg-emerald-500/15 dark:text-emerald-100">
          <div className="flex items-center gap-2">
            <Link2 className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
            <span>Created:</span>
            <code className="rounded bg-white px-2 py-0.5 text-xs text-emerald-800 border border-emerald-200 dark:border-emerald-500/30 dark:bg-slate-900 dark:text-emerald-300">
              {createdURL}
            </code>
          </div>
          <CopyButton value={createdURL} label="Copy URL" />
        </div>
      )}

      {error && (
        <div className="rounded-xl border border-red-300 bg-red-50 px-4 py-3 text-xs text-red-700 dark:border-red-500/40 dark:bg-red-500/15 dark:text-red-200">
          {error}
        </div>
      )}

      <Modal
        open={showCreate}
        title="Create Short Redirect Link"
        subtitle="Shorten a destination URL with optional custom slug, policy, and lifecycle limits."
        onClose={() => {
          setShowCreate(false)
          setShowAdvanced(false)
        }}
      >
        <form onSubmit={handleCreate} className="space-y-4">
          <div className="space-y-4">
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
                Destination URL
              </label>
              <input
                type="url"
                required
                autoFocus
                value={destination}
                onChange={(e) => setDestination(e.target.value)}
                placeholder="https://docs.example.com/launch"
                className={inputCls}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
                Custom Slug (optional)
              </label>
              <input
                type="text"
                value={slug}
                onChange={(e) => setSlug(e.target.value)}
                placeholder="q1-roadmap"
                className={inputCls}
              />
            </div>

            <div className="rounded-lg border border-slate-200 dark:border-slate-700">
              <button
                type="button"
                onClick={() => setShowAdvanced((v) => !v)}
                className="flex w-full items-center justify-between px-3 py-2.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:text-slate-300 dark:hover:bg-slate-700/50 cursor-pointer"
              >
                <span>Advanced options (policy, max clicks, expiry)</span>
                <ChevronDown
                  className={`h-4 w-4 text-slate-400 transition-transform ${showAdvanced ? 'rotate-180' : ''}`}
                />
              </button>
              {showAdvanced && (
                <div className="space-y-4 border-t border-slate-200 p-3.5 dark:border-slate-700">
                  <div>
                    <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
                      Access Policy (optional)
                    </label>
                    <select
                      value={policyId}
                      onChange={(e) => setPolicyId(e.target.value)}
                      className={inputCls}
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
                    <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
                      Max Clicks (optional)
                    </label>
                    <input
                      type="number"
                      min={1}
                      value={maxAccesses}
                      onChange={(e) => setMaxAccesses(e.target.value)}
                      placeholder="Unlimited"
                      className={inputCls}
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
                      Expires In (hours, optional)
                    </label>
                    <input
                      type="number"
                      min={1}
                      value={expiresHours}
                      onChange={(e) => setExpiresHours(e.target.value)}
                      placeholder="Never"
                      className={inputCls}
                    />
                  </div>
                </div>
              )}
            </div>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => {
                setShowCreate(false)
                setShowAdvanced(false)
              }}
              className="rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-600 dark:bg-slate-700 dark:text-slate-200 dark:hover:bg-slate-600 cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="rounded-lg bg-indigo-600 px-4 py-2 text-xs font-medium text-white hover:bg-indigo-700 disabled:opacity-50 cursor-pointer"
            >
              {submitting ? 'Creating...' : 'Create link'}
            </button>
          </div>
        </form>
      </Modal>

      <div className="relative">
        <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
        <input
          type="text"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Filter by slug, destination, or type..."
          className="w-full rounded-lg border border-slate-300 bg-white py-2 pl-9 pr-3 text-sm text-slate-900 shadow-2xs placeholder:text-slate-400 focus:border-indigo-600 focus:outline-none focus:ring-2 focus:ring-indigo-500/20 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:placeholder:text-slate-400"
        />
      </div>

      <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-xs dark:border-slate-700 dark:bg-slate-800">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 bg-slate-100/80 text-xs uppercase tracking-wider text-slate-600 dark:border-slate-700 dark:bg-slate-800/80 dark:text-slate-300">
              <tr>
                <th className="px-4 py-3">Slug</th>
                <th className="px-4 py-3">Type</th>
                <th className="px-4 py-3">Destination</th>
                <th className="px-4 py-3">Clicks</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-700/80">
              {loading ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-slate-500 dark:text-slate-400">
                    Loading links...
                  </td>
                </tr>
              ) : filtered.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-slate-500 dark:text-slate-400">
                    No links found. Create your first short link above.
                  </td>
                </tr>
              ) : (
                filtered.map((item) => (
                  <tr key={item.link_id} className="hover:bg-slate-50 dark:hover:bg-slate-700/40">
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-xs font-medium text-indigo-700 dark:text-indigo-300">
                      <div className="flex items-center gap-2">
                        <a
                          href={publicURL(item)}
                          target="_blank"
                          rel="noreferrer"
                          title={publicURL(item)}
                          className="hover:underline"
                        >
                          /{item.slug}
                        </a>
                        <CopyButton value={publicURL(item)} />
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3">
                      <span className="rounded-md border border-slate-200 bg-slate-100 px-2 py-0.5 text-xs font-medium capitalize text-slate-700 dark:border-slate-600 dark:bg-slate-700 dark:text-slate-200">
                        {item.type}
                      </span>
                    </td>
                    <td className="max-w-xs truncate px-4 py-3 text-xs text-slate-700 dark:text-slate-200">
                      {item.destination_url ? (
                        <a
                          href={item.destination_url}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1 hover:text-indigo-600 dark:hover:text-indigo-300"
                        >
                          <span className="truncate">{item.destination_url}</span>
                          <ExternalLink className="h-3 w-3 shrink-0 text-slate-400" />
                        </a>
                      ) : (
                        <span className="text-slate-400">—</span>
                      )}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-xs font-medium text-slate-700 dark:text-slate-200">
                      {item.access_count}
                      {item.max_accesses ? (
                        <span className="text-slate-400"> / {item.max_accesses}</span>
                      ) : null}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3">
                      <button
                        type="button"
                        onClick={() => handleToggleEnabled(item)}
                        className={`rounded-full px-2.5 py-0.5 text-xs font-medium cursor-pointer ${
                          item.enabled
                            ? 'bg-emerald-100 text-emerald-800 hover:bg-emerald-200 dark:bg-emerald-500/20 dark:text-emerald-300'
                            : 'bg-slate-200 text-slate-600 hover:bg-slate-300 dark:bg-slate-700 dark:text-slate-300'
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
                          className="rounded-md p-1.5 text-slate-500 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-700 dark:hover:text-white cursor-pointer"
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
                          className="rounded-md p-1.5 text-slate-500 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-700 dark:hover:text-white cursor-pointer"
                        >
                          <Pencil className="h-4 w-4" />
                        </button>
                        <button
                          type="button"
                          title="Delete"
                          onClick={() => handleDelete(item)}
                          className="rounded-md p-1.5 text-slate-500 hover:bg-red-50 hover:text-red-600 dark:text-slate-300 dark:hover:bg-red-500/20 dark:hover:text-red-300 cursor-pointer"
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
                <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Destination URL
                </label>
                <input
                  type="url"
                  required
                  value={editDest}
                  onChange={(e) => setEditDest(e.target.value)}
                  className={inputCls}
                />
              </div>
            )}
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
                Max Clicks (leave blank for unlimited)
              </label>
              <input
                type="number"
                min={1}
                value={editMax}
                onChange={(e) => setEditMax(e.target.value)}
                className={inputCls}
              />
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setEditing(null)}
                className="rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-600 dark:bg-slate-700 dark:text-slate-200 dark:hover:bg-slate-600 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="rounded-lg bg-indigo-600 px-4 py-2 text-xs font-medium text-white hover:bg-indigo-700 cursor-pointer"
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
          <div className="py-10 text-center text-sm text-slate-500 dark:text-slate-300">Loading analytics...</div>
        ) : (
          <div className="space-y-5">
            <div className="grid grid-cols-3 gap-3">
              <div className="rounded-xl border border-slate-200 bg-slate-50 p-4 dark:border-slate-700 dark:bg-slate-900">
                <div className="text-xs text-slate-600 dark:text-slate-400">Total Clicks</div>
                <div className="mt-1 text-2xl font-semibold text-slate-900 dark:text-slate-100">
                  {stats.total_clicks}
                </div>
              </div>
              <div className="rounded-xl border border-slate-200 bg-slate-50 p-4 dark:border-slate-700 dark:bg-slate-900">
                <div className="text-xs text-slate-600 dark:text-slate-400">Top Referer</div>
                <div className="mt-1 truncate text-sm font-medium text-slate-800 dark:text-slate-200">
                  {stats.top_referers[0]?.key || 'direct'}
                </div>
              </div>
              <div className="rounded-xl border border-slate-200 bg-slate-50 p-4 dark:border-slate-700 dark:bg-slate-900">
                <div className="text-xs text-slate-600 dark:text-slate-400">Recent Events</div>
                <div className="mt-1 text-2xl font-semibold text-slate-900 dark:text-slate-100">
                  {stats.recent_events.length}
                </div>
              </div>
            </div>

            {stats.top_referers.length > 0 && (
              <div>
                <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                  Referers
                </h4>
                <div className="space-y-1.5">
                  {stats.top_referers.map((b) => (
                    <div
                      key={b.key}
                      className="flex items-center justify-between rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs dark:border-slate-700 dark:bg-slate-900"
                    >
                      <span className="truncate text-slate-700 dark:text-slate-200">{b.key}</span>
                      <span className="font-mono font-medium text-indigo-700 dark:text-indigo-300">{b.count}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div>
              <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                Recent Accesses
              </h4>
              {stats.recent_events.length === 0 ? (
                <p className="text-xs text-slate-500 dark:text-slate-400">No recorded click events yet.</p>
              ) : (
                <div className="max-h-48 overflow-y-auto rounded-lg border border-slate-200 bg-slate-50 dark:border-slate-700 dark:bg-slate-900">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-slate-200 text-slate-500 dark:border-slate-700 dark:text-slate-400">
                      <tr>
                        <th className="px-3 py-2">Time</th>
                        <th className="px-3 py-2">IP (anonymized)</th>
                        <th className="px-3 py-2">Referer</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 text-slate-700 dark:divide-slate-700/60 dark:text-slate-200">
                      {stats.recent_events.slice(0, 15).map((ev) => (
                        <tr key={ev.id}>
                          <td className="whitespace-nowrap px-3 py-1.5 text-slate-500 dark:text-slate-400">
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
