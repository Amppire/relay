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
          <h2 className="text-xl font-semibold text-zinc-100">API Keys</h2>
          <p className="text-sm text-zinc-400">
            Generate scoped <code className="text-zinc-300">rly_live_...</code> tokens for{' '}
            <code className="text-zinc-300">relayctl</code> and CI/CD pipelines.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setShowCreate(true)}
          className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-indigo-500 cursor-pointer"
        >
          <Plus className="h-4 w-4" />
          New API key
        </button>
      </div>

      {newKey && (
        <div className="space-y-2 rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-sm text-amber-200">
          <div className="flex items-center gap-2 font-medium text-amber-300">
            <ShieldAlert className="h-4 w-4" />
            Store this token securely — it will not be shown again.
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-zinc-950/70 p-2.5">
            <code className="break-all font-mono text-xs text-amber-100">{newKey.token}</code>
            <CopyButton value={newKey.token} label="Copy token" />
          </div>
        </div>
      )}

      {error && (
        <div className="rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-3 text-xs text-red-300">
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
            <label className="mb-1 block text-xs font-medium text-zinc-400">Key Name</label>
            <input
              type="text"
              required
              autoFocus
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="GitHub Actions Deploy"
              className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-indigo-500 focus:outline-none"
            />
          </div>
          <div>
            <label className="mb-2 block text-xs font-medium text-zinc-400">Scopes</label>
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
                        ? 'border-indigo-500 bg-indigo-500/20 text-indigo-200'
                        : 'border-zinc-800 bg-zinc-950 text-zinc-400 hover:border-zinc-700'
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
              className="rounded-lg border border-zinc-800 px-3.5 py-2 text-xs font-medium text-zinc-300 hover:bg-zinc-800 cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={creating || selectedScopes.length === 0}
              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-4 py-2 text-xs font-medium text-white hover:bg-indigo-500 disabled:opacity-50 cursor-pointer"
            >
              <Plus className="h-3.5 w-3.5" />
              {creating ? 'Generating...' : 'Generate API key'}
            </button>
          </div>
        </form>
      </Modal>

      <div className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/50">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-zinc-800 bg-zinc-900/90 text-xs uppercase tracking-wider text-zinc-400">
            <tr>
              <th className="px-4 py-3">Name</th>
              <th className="px-4 py-3">Prefix</th>
              <th className="px-4 py-3">Scopes</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-zinc-800/70">
            {loading ? (
              <tr>
                <td colSpan={5} className="px-4 py-8 text-center text-zinc-500">
                  Loading API keys...
                </td>
              </tr>
            ) : keys.length === 0 ? (
              <tr>
                <td colSpan={5} className="px-4 py-8 text-center text-zinc-500">
                  No API keys created yet.
                </td>
              </tr>
            ) : (
              keys.map((k) => (
                <tr key={k.id} className="hover:bg-zinc-800/30">
                  <td className="px-4 py-3 font-medium text-zinc-100">
                    <div className="flex items-center gap-2">
                      <Key className="h-3.5 w-3.5 text-zinc-500" />
                      {k.name}
                    </div>
                  </td>
                  <td className="px-4 py-3 font-mono text-xs text-zinc-300">{k.key_prefix}…</td>
                  <td className="px-4 py-3">
                    <div className="flex flex-wrap gap-1">
                      {k.scopes.map((s) => (
                        <span
                          key={s}
                          className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-[11px] text-zinc-300"
                        >
                          {s}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td className="px-4 py-3 text-xs">
                    {k.revoked_at ? (
                      <span className="rounded-full bg-red-500/15 px-2.5 py-0.5 text-red-300">Revoked</span>
                    ) : (
                      <span className="rounded-full bg-emerald-500/15 px-2.5 py-0.5 text-emerald-300">Active</span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-right">
                    {!k.revoked_at && (
                      <button
                        type="button"
                        onClick={() => handleRevoke(k.id)}
                        className="rounded-md p-1.5 text-zinc-400 hover:bg-red-500/15 hover:text-red-400 cursor-pointer"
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
