import { useEffect, useState } from 'react'
import { Globe, Plus, Trash2 } from 'lucide-react'
import { api, APIError } from '../lib/api'
import type { CustomDomain } from '../lib/types'
import { Modal } from './Modal'

const inputCls =
  'w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-indigo-600 focus:outline-none focus:ring-2 focus:ring-indigo-500/20 dark:border-slate-600 dark:bg-slate-900 dark:text-slate-100 dark:placeholder:text-slate-400'

export function DomainsView() {
  const [domains, setDomains] = useState<CustomDomain[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [showAdd, setShowAdd] = useState(false)

  const [hostname, setHostname] = useState('')
  const [adding, setAdding] = useState(false)

  async function load() {
    setLoading(true)
    setError('')
    try {
      setDomains(await api.listDomains())
    } catch (err) {
      setError(err instanceof APIError ? err.message : 'Failed to load domains')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [])

  async function handleAdd(e: React.FormEvent) {
    e.preventDefault()
    setAdding(true)
    setError('')
    try {
      await api.createDomain(hostname.trim())
      setHostname('')
      setShowAdd(false)
      await load()
    } catch (err) {
      setError(err instanceof APIError ? err.message : 'Failed to add domain')
    } finally {
      setAdding(false)
    }
  }

  async function handleDelete(id: string) {
    setError('')
    try {
      await api.deleteDomain(id)
      setDomains((prev) => prev.filter((d) => d.id !== id))
    } catch (err) {
      setError(err instanceof APIError ? err.message : 'Failed to delete domain')
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-100">Custom Domains</h2>
          <p className="text-sm text-slate-600 dark:text-slate-300">
            Bind vanity hostnames (e.g. <code className="font-mono text-slate-800 dark:text-slate-200">go.company.com</code>)
            to serve short links and pastes for this workspace.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setShowAdd(true)}
          className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-medium text-white shadow-xs hover:bg-indigo-700 cursor-pointer"
        >
          <Plus className="h-4 w-4" />
          Add domain
        </button>
      </div>

      {error && (
        <div className="rounded-xl border border-red-300 bg-red-50 px-4 py-3 text-xs text-red-700 dark:border-red-500/40 dark:bg-red-500/15 dark:text-red-200">
          {error}
        </div>
      )}

      <Modal
        open={showAdd}
        title="Add Custom Domain"
        subtitle="Point a CNAME or A record for this hostname to your Relay instance."
        onClose={() => setShowAdd(false)}
      >
        <form onSubmit={handleAdd} className="space-y-4">
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">Hostname</label>
            <input
              type="text"
              required
              autoFocus
              value={hostname}
              onChange={(e) => setHostname(e.target.value)}
              placeholder="go.company.com"
              className={`${inputCls} font-mono text-xs`}
            />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setShowAdd(false)}
              className="rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-600 dark:bg-slate-700 dark:text-slate-200 dark:hover:bg-slate-600 cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={adding}
              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-4 py-2 text-xs font-medium text-white hover:bg-indigo-700 disabled:opacity-50 cursor-pointer"
            >
              <Plus className="h-3.5 w-3.5" />
              {adding ? 'Adding...' : 'Add domain'}
            </button>
          </div>
        </form>
      </Modal>

      <div className="space-y-3">
        {loading ? (
          <div className="py-6 text-center text-sm text-slate-500 dark:text-slate-400">Loading domains...</div>
        ) : domains.length === 0 ? (
          <div className="rounded-xl border border-slate-200 bg-white py-8 text-center text-sm text-slate-500 shadow-xs dark:border-slate-700 dark:bg-slate-800 dark:text-slate-400">
            No domains registered yet.
          </div>
        ) : (
          domains.map((d) => (
            <div
              key={d.id}
              className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-200 bg-white p-4 shadow-xs dark:border-slate-700 dark:bg-slate-800"
            >
              <div className="flex items-center gap-3">
                <Globe className="h-4 w-4 text-indigo-600 dark:text-indigo-400" />
                <span className="font-mono text-sm font-medium text-slate-900 dark:text-slate-100">{d.hostname}</span>
                {d.is_default && (
                  <span className="rounded-full bg-indigo-50 px-2.5 py-0.5 text-[11px] font-medium text-indigo-700 dark:bg-indigo-500/20 dark:text-indigo-300">
                    Default
                  </span>
                )}
              </div>
              {!d.is_default && (
                <button
                  type="button"
                  onClick={() => handleDelete(d.id)}
                  className="rounded-md p-1.5 text-slate-500 hover:bg-red-50 hover:text-red-600 dark:text-slate-300 dark:hover:bg-red-500/20 dark:hover:text-red-300 cursor-pointer"
                  title="Delete domain"
                >
                  <Trash2 className="h-4 w-4" />
                </button>
              )}
            </div>
          ))
        )}
      </div>
    </div>
  )
}
