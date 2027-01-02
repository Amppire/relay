import { useEffect, useState } from 'react'
import { Plus, Shield, Trash2 } from 'lucide-react'
import { api, APIError } from '../lib/api'
import type { Policy } from '../lib/types'
import { Modal } from './Modal'

const inputCls =
  'w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-indigo-600 focus:outline-none focus:ring-2 focus:ring-indigo-500/20 dark:border-slate-600 dark:bg-slate-900 dark:text-slate-100 dark:placeholder:text-slate-400'

export function PoliciesView() {
  const [policies, setPolicies] = useState<Policy[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [showCreate, setShowCreate] = useState(false)

  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [cidrs, setCidrs] = useState('')
  const [emailDomains, setEmailDomains] = useState('')
  const [requireAuth, setRequireAuth] = useState(false)
  const [requireMFA, setRequireMFA] = useState(false)
  const [creating, setCreating] = useState(false)

  async function load() {
    setLoading(true)
    setError('')
    try {
      setPolicies(await api.listPolicies())
    } catch (err) {
      setError(err instanceof APIError ? err.message : 'Failed to load policies')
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
      const allowedCIDRs = cidrs
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
      const domains = emailDomains
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)

      await api.createPolicy(name.trim(), description.trim(), {
        allow: {
          allowed_cidrs: allowedCIDRs.length ? allowedCIDRs : undefined,
          email_domains: domains.length ? domains : undefined,
          authenticated: requireAuth ? true : undefined,
          mfa: requireMFA ? true : undefined,
        },
      })
      setName('')
      setDescription('')
      setCidrs('')
      setEmailDomains('')
      setRequireAuth(false)
      setRequireMFA(false)
      setShowCreate(false)
      await load()
    } catch (err) {
      setError(err instanceof APIError ? err.message : 'Failed to create policy')
    } finally {
      setCreating(false)
    }
  }

  async function handleDelete(id: string) {
    try {
      await api.deletePolicy(id)
      setPolicies((prev) => prev.filter((p) => p.id !== id))
    } catch (err) {
      setError(err instanceof APIError ? err.message : 'Failed to delete policy')
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-100">Access Policies</h2>
          <p className="text-sm text-slate-600 dark:text-slate-300">
            Default-DENY structured policies controlling CIDR ranges, email domains, and authentication requirements.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setShowCreate(true)}
          className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-medium text-white shadow-xs hover:bg-indigo-700 cursor-pointer"
        >
          <Plus className="h-4 w-4" />
          New policy
        </button>
      </div>

      {error && (
        <div className="rounded-xl border border-red-300 bg-red-50 px-4 py-3 text-xs text-red-700 dark:border-red-500/40 dark:bg-red-500/15 dark:text-red-200">
          {error}
        </div>
      )}

      <Modal
        open={showCreate}
        title="New Access Policy"
        subtitle="Define allow conditions evaluated against incoming requests (default DENY)."
        onClose={() => setShowCreate(false)}
      >
        <form onSubmit={handleCreate} className="space-y-4">
          <div className="space-y-4">
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">Policy Name</label>
              <input
                type="text"
                required
                autoFocus
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Corporate VPN Only"
                className={inputCls}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
                Description (optional)
              </label>
              <input
                type="text"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Restrict to office subnets"
                className={inputCls}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
                Allowed CIDRs (comma-separated)
              </label>
              <input
                type="text"
                value={cidrs}
                onChange={(e) => setCidrs(e.target.value)}
                placeholder="10.0.0.0/8, 198.51.100.0/24"
                className={`${inputCls} font-mono text-xs`}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
                Allowed Email Domains (comma-separated)
              </label>
              <input
                type="text"
                value={emailDomains}
                onChange={(e) => setEmailDomains(e.target.value)}
                placeholder="company.com, partner.org"
                className={inputCls}
              />
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-6 text-xs text-slate-700 dark:text-slate-200">
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={requireAuth}
                onChange={(e) => setRequireAuth(e.target.checked)}
                className="h-4 w-4 accent-indigo-600"
              />
              Require authenticated identity
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={requireMFA}
                onChange={(e) => setRequireMFA(e.target.checked)}
                className="h-4 w-4 accent-indigo-600"
              />
              Require MFA
            </label>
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
              disabled={creating}
              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-4 py-2 text-xs font-medium text-white hover:bg-indigo-700 disabled:opacity-50 cursor-pointer"
            >
              <Plus className="h-3.5 w-3.5" />
              {creating ? 'Creating...' : 'Create policy'}
            </button>
          </div>
        </form>
      </Modal>

      <div className="grid gap-3">
        {loading ? (
          <div className="py-6 text-center text-sm text-slate-500 dark:text-slate-400">Loading policies...</div>
        ) : policies.length === 0 ? (
          <div className="rounded-xl border border-slate-200 bg-white py-8 text-center text-sm text-slate-500 shadow-xs dark:border-slate-700 dark:bg-slate-800 dark:text-slate-400">
            No access policies configured yet.
          </div>
        ) : (
          policies.map((p) => (
            <div
              key={p.id}
              className="flex flex-wrap items-start justify-between gap-4 rounded-xl border border-slate-200 bg-white p-4 shadow-xs dark:border-slate-700 dark:bg-slate-800"
            >
              <div className="space-y-1.5">
                <div className="flex items-center gap-2">
                  <Shield className="h-4 w-4 text-indigo-600 dark:text-indigo-400" />
                  <span className="font-medium text-slate-900 dark:text-slate-100">{p.name}</span>
                  <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] text-slate-600 dark:bg-slate-700 dark:text-slate-300">
                    v{p.version}
                  </span>
                </div>
                {p.description && <p className="text-xs text-slate-600 dark:text-slate-300">{p.description}</p>}
                <pre className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-[11px] text-slate-800 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200">
                  {JSON.stringify(p.rules, null, 2)}
                </pre>
              </div>
              <button
                type="button"
                onClick={() => handleDelete(p.id)}
                className="rounded-md p-1.5 text-slate-500 hover:bg-red-50 hover:text-red-600 dark:text-slate-300 dark:hover:bg-red-500/20 dark:hover:text-red-300 cursor-pointer"
                title="Delete policy"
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
