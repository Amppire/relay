import { useEffect, useState } from 'react'
import { Key, Plus, ShieldAlert, Trash2 } from 'lucide-react'
import { api, APIError } from '../lib/api'
import type { APIKey, CreateAPIKeyResponse } from '../lib/types'
import { CopyButton } from './CopyButton'
import { Modal } from './Modal'

const PRESET_SCOPES = [
  'link:read',
  'link:write',
  'paste:write',
  'secret:write',
  'policy:read',
  'policy:write',
  'webhook:read',
  'webhook:write',
  'audit:read',
  '*',
]

const inputCls =
  'w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-indigo-600 focus:outline-none focus:ring-2 focus:ring-indigo-500/20 dark:border-slate-600 dark:bg-slate-900 dark:text-slate-100 dark:placeholder:text-slate-400'

export function APIKeysView() {
  const [keys, setKeys] = useState<APIKey[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [showCreate, setShowCreate] = useState(false)

  const [name, setName] = useState('')
  const [selectedScopes, setSelectedScopes] = useState<string[]>(['link:read', 'link:write'])
  const [creating, setCreating] = useState(false)
  const [newKey, setNewKey] = useState<CreateAPIKeyResponse | null>(null)

  async function load() {
    setLoading(true)
    setError('')
    try {
      setKeys(await api.listAPIKeys())
    } catch (err) {
      setError(err instanceof APIError ? err.message : 'Failed to load API keys')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [])

  function toggleScope(scope: string) {
    setSelectedScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope],
    )
  }

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault()
    setCreating(true)
    setError('')
    setNewKey(null)
    try {
      const resp = await api.createAPIKey(name.trim(), selectedScopes)
      setNewKey(resp)
      setName('')
      setShowCreate(false)
      await load()
    } catch (err) {
      setError(err instanceof APIError ? err.message : 'Failed to create API key')
    } finally {
      setCreating(false)
    }
  }

  async function handleRevoke(id: string) {
    try {
      await api.revokeAPIKey(id)
      await load()
    } catch (err) {
      setError(err instanceof APIError ? err.message : 'Failed to revoke API key')
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-100">API Keys</h2>
          <p className="text-sm text-slate-600 dark:text-slate-300">
            Generate scoped <code className="font-mono text-slate-800 dark:text-slate-200">rly_live_...</code> tokens for{' '}
            <code className="font-mono text-slate-800 dark:text-slate-200">relayctl</code> and CI/CD pipelines.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setShowCreate(true)}
          className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-medium text-white shadow-xs hover:bg-indigo-700 cursor-pointer"
        >
          <Plus className="h-4 w-4" />
          New API key
        </button>
      </div>

      {newKey && (
        <div className="space-y-2 rounded-xl border border-amber-300 bg-amber-50 p-4 text-sm text-amber-900 dark:border-amber-500/40 dark:bg-amber-500/15 dark:text-amber-100">
          <div className="flex items-center gap-2 font-medium text-amber-800 dark:text-amber-300">
            <ShieldAlert className="h-4 w-4" />
            Store this token securely — it will not be shown again.
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-200 bg-white p-2.5 dark:border-amber-500/30 dark:bg-slate-900">
            <code className="break-all font-mono text-xs text-slate-900 dark:text-amber-100">{newKey.token}</code>
            <CopyButton value={newKey.token} label="Copy token" />
          </div>
        </div>
      )}

      {error && (
        <div className="rounded-xl border border-red-300 bg-red-50 px-4 py-3 text-xs text-red-700 dark:border-red-500/40 dark:bg-red-500/15 dark:text-red-200">
          {error}
        </div>
      )}

      <Modal
        open={showCreate}
        title="Mint Scoped API Key"
        subtitle="Select the least-privilege scopes required for your CLI or automation."
        onClose={() => setShowCreate(false)}
      >
        <form onSubmit={handleCreate} className="space-y-4">
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">Key Name</label>
            <input
              type="text"
              required
              autoFocus
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="GitHub Actions Deploy"
              className={inputCls}
            />
          </div>
          <div>
            <label className="mb-2 block text-xs font-medium text-slate-700 dark:text-slate-300">Scopes</label>
            <div className="flex flex-wrap gap-2">
              {PRESET_SCOPES.map((scope) => {
                const active = selectedScopes.includes(scope)
                return (
                  <button
                    key={scope}
                    type="button"
                    onClick={() => toggleScope(scope)}
                    className={`rounded-md border px-2.5 py-1 font-mono text-xs transition cursor-pointer ${
                      active
                        ? 'border-indigo-600 bg-indigo-50 text-indigo-700 dark:border-indigo-400 dark:bg-indigo-500/20 dark:text-indigo-200'
                        : 'border-slate-300 bg-white text-slate-600 hover:border-slate-400 dark:border-slate-600 dark:bg-slate-900 dark:text-slate-300'
                    }`}
                  >
                    {scope}
                  </button>
                )
              })}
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
              disabled={creating || selectedScopes.length === 0}
              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-4 py-2 text-xs font-medium text-white hover:bg-indigo-700 disabled:opacity-50 cursor-pointer"
            >
              <Plus className="h-3.5 w-3.5" />
              {creating ? 'Generating...' : 'Generate API key'}
            </button>
          </div>
        </form>
      </Modal>

      <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-xs dark:border-slate-700 dark:bg-slate-800">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-slate-200 bg-slate-100/80 text-xs uppercase tracking-wider text-slate-600 dark:border-slate-700 dark:bg-slate-800/80 dark:text-slate-300">
            <tr>
              <th className="px-4 py-3">Name</th>
              <th className="px-4 py-3">Prefix</th>
              <th className="px-4 py-3">Scopes</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 dark:divide-slate-700/80">
            {loading ? (
              <tr>
                <td colSpan={5} className="px-4 py-8 text-center text-slate-500 dark:text-slate-400">
                  Loading API keys...
                </td>
              </tr>
            ) : keys.length === 0 ? (
              <tr>
                <td colSpan={5} className="px-4 py-8 text-center text-slate-500 dark:text-slate-400">
                  No API keys created yet.
                </td>
              </tr>
            ) : (
              keys.map((k) => (
                <tr key={k.id} className="hover:bg-slate-50 dark:hover:bg-slate-700/40">
                  <td className="px-4 py-3 font-medium text-slate-900 dark:text-slate-100">
                    <div className="flex items-center gap-2">
                      <Key className="h-3.5 w-3.5 text-slate-400" />
                      {k.name}
                    </div>
                  </td>
                  <td className="px-4 py-3 font-mono text-xs text-slate-700 dark:text-slate-200">{k.key_prefix}…</td>
                  <td className="px-4 py-3">
                    <div className="flex flex-wrap gap-1">
                      {k.scopes.map((s) => (
                        <span
                          key={s}
                          className="rounded border border-slate-200 bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] text-slate-700 dark:border-slate-600 dark:bg-slate-700 dark:text-slate-200"
                        >
                          {s}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td className="px-4 py-3 text-xs font-medium">
                    {k.revoked_at ? (
                      <span className="rounded-full bg-red-100 px-2.5 py-0.5 text-red-700 dark:bg-red-500/20 dark:text-red-300">
                        Revoked
                      </span>
                    ) : (
                      <span className="rounded-full bg-emerald-100 px-2.5 py-0.5 text-emerald-800 dark:bg-emerald-500/20 dark:text-emerald-300">
                        Active
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-right">
                    {!k.revoked_at && (
                      <button
                        type="button"
                        onClick={() => handleRevoke(k.id)}
                        className="rounded-md p-1.5 text-slate-500 hover:bg-red-50 hover:text-red-600 dark:text-slate-300 dark:hover:bg-red-500/20 dark:hover:text-red-300 cursor-pointer"
                        title="Revoke key"
                      >
                        <Trash2 className="h-4 w-4" />
                      </button>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  )
}
