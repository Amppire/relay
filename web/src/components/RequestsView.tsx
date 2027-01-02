import { useState } from 'react'
import { Inbox, KeyRound, ShieldAlert, Unlock } from 'lucide-react'
import { api, APIError } from '../lib/api'
import { decryptFromRequestPortal, generateRequestKeyPair } from '../lib/crypto'
import { CopyButton } from './CopyButton'

const inputCls =
  'w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-indigo-600 focus:outline-none focus:ring-2 focus:ring-indigo-500/20 dark:border-slate-600 dark:bg-slate-900 dark:text-slate-100 dark:placeholder:text-slate-400'

export function RequestsView() {
  const [tab, setTab] = useState<'create' | 'collect'>('create')

  // Create portal state
  const [title, setTitle] = useState('')
  const [slug, setSlug] = useState('')
  const [expiresHours, setExpiresHours] = useState('48')
  const [creating, setCreating] = useState(false)
  const [portalURL, setPortalURL] = useState('')
  const [privateKey, setPrivateKey] = useState('')
  const [createError, setCreateError] = useState('')

  // Collect / decrypt state
  const [portalInput, setPortalInput] = useState('')
  const [collectPrivKey, setCollectPrivKey] = useState('')
  const [checking, setChecking] = useState(false)
  const [statusMsg, setStatusMsg] = useState('')
  const [decryptedSecret, setDecryptedSecret] = useState('')
  const [collectError, setCollectError] = useState('')

  async function handleCreatePortal(e: React.FormEvent) {
    e.preventDefault()
    setCreating(true)
    setCreateError('')
    setPortalURL('')
    setPrivateKey('')
    try {
      const pair = await generateRequestKeyPair()
      const expiresAt = expiresHours
        ? new Date(Date.now() + Number(expiresHours) * 3600 * 1000).toISOString()
        : undefined
      const resp = await api.createRequestPortal({
        public_key: pair.publicKeyB64,
        title: title.trim() || undefined,
        slug: slug.trim() || undefined,
        expires_at: expiresAt,
      })

      // Build frontend-routable URL (/r/{slug})
      const parsed = new URL(resp.url)
      const segments = parsed.pathname.split('/').filter(Boolean)
      const createdSlug = segments[segments.length - 1]
      const uiPortalURL = `${window.location.origin}/r/${createdSlug}`

      sessionStorage.setItem(`relay_req_priv_${createdSlug}`, pair.privateKeyB64)
      setPortalURL(uiPortalURL)
      setPrivateKey(pair.privateKeyB64)
      setTitle('')
      setSlug('')
    } catch (err) {
      setCreateError(err instanceof APIError ? err.message : 'Failed to create request portal')
    } finally {
      setCreating(false)
    }
  }

  async function handleCollect(e: React.FormEvent) {
    e.preventDefault()
    setChecking(true)
    setCollectError('')
    setStatusMsg('')
    setDecryptedSecret('')
    try {
      let targetSlug = portalInput.trim()
      if (targetSlug.startsWith('http://') || targetSlug.startsWith('https://')) {
        const u = new URL(targetSlug)
        const parts = u.pathname.split('/').filter(Boolean)
        targetSlug = parts[parts.length - 1] || ''
      }
      if (!targetSlug) {
        throw new Error('Enter a valid portal URL or slug')
      }

      const info = await api.getRequestPortal(targetSlug)
      if (!info.fulfilled || !info.encrypted_payload || !info.encrypted_key || !info.nonce) {
        setStatusMsg('Portal is active and waiting for the recipient to submit their encrypted payload.')
        return
      }

      const priv = collectPrivKey.trim() || sessionStorage.getItem(`relay_req_priv_${targetSlug}`) || ''
      if (!priv) {
        throw new Error('Private key is required to decrypt this submission.')
      }

      const clear = await decryptFromRequestPortal(
        info.encrypted_payload,
        info.encrypted_key,
        info.nonce,
        priv,
      )
      setDecryptedSecret(clear)
    } catch (err) {
      if (err instanceof APIError) {
        setCollectError(err.message)
      } else if (err instanceof Error) {
        setCollectError(err.message)
      } else {
        setCollectError('Failed to decrypt submission')
      }
    } finally {
      setChecking(false)
    }
  }

  return (
    <div className="max-w-3xl space-y-6">
      <div>
        <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-100">Asymmetric Request Portals</h2>
        <p className="text-sm text-slate-600 dark:text-slate-300">
          Collect secrets from external parties securely. Your browser generates an ECDH keypair — only the public key is
          stored on Relay, and only your private key can decrypt the submission.
        </p>
      </div>

      <div className="inline-flex rounded-lg border border-slate-200 bg-slate-100 p-1 text-xs dark:border-slate-700 dark:bg-slate-800">
        <button
          type="button"
          onClick={() => setTab('create')}
          className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition cursor-pointer ${
            tab === 'create'
              ? 'bg-white text-slate-900 shadow-2xs dark:bg-slate-700 dark:text-white'
              : 'text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white'
          }`}
        >
          <Inbox className="h-3.5 w-3.5" />
          Create Portal
        </button>
        <button
          type="button"
          onClick={() => setTab('collect')}
          className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition cursor-pointer ${
            tab === 'collect'
              ? 'bg-white text-slate-900 shadow-2xs dark:bg-slate-700 dark:text-white'
              : 'text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white'
          }`}
        >
          <Unlock className="h-3.5 w-3.5" />
          Check & Decrypt Submission
        </button>
      </div>

      {tab === 'create' ? (
        <div className="space-y-4">
          {portalURL && (
            <div className="space-y-3 rounded-xl border border-amber-300 bg-amber-50 p-4 text-sm text-amber-900 dark:border-amber-500/40 dark:bg-amber-500/15 dark:text-amber-100">
              <div className="flex items-center gap-2 font-medium text-amber-800 dark:text-amber-300">
                <ShieldAlert className="h-4 w-4" />
                Save your Private Key now — Relay never stores it.
              </div>
              <div className="space-y-2">
                <div className="text-xs font-medium text-slate-700 dark:text-slate-200">
                  1. Share this Portal URL with the sender:
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-200 bg-white p-2.5 dark:border-amber-500/30 dark:bg-slate-900">
                  <code className="break-all font-mono text-xs text-slate-900 dark:text-amber-100">{portalURL}</code>
                  <CopyButton value={portalURL} label="Copy URL" />
                </div>
              </div>
              <div className="space-y-2">
                <div className="text-xs font-medium text-slate-700 dark:text-slate-200">
                  2. Keep this Private Key to decrypt their response:
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-200 bg-white p-2.5 dark:border-amber-500/30 dark:bg-slate-900">
                  <code className="max-w-lg truncate font-mono text-xs text-slate-900 dark:text-amber-100">
                    {privateKey}
                  </code>
                  <CopyButton value={privateKey} label="Copy Private Key" />
                </div>
              </div>
            </div>
          )}

          {createError && (
            <div className="rounded-xl border border-red-300 bg-red-50 px-4 py-3 text-xs text-red-700 dark:border-red-500/40 dark:bg-red-500/15 dark:text-red-200">
              {createError}
            </div>
          )}

          <form
            onSubmit={handleCreatePortal}
            className="space-y-4 rounded-xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-700 dark:bg-slate-800"
          >
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
                Request Title (optional)
              </label>
              <input
                type="text"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="Stripe Production API Key"
                className={inputCls}
              />
            </div>
            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Custom Slug (optional)
                </label>
                <input
                  type="text"
                  value={slug}
                  onChange={(e) => setSlug(e.target.value)}
                  placeholder="vendor-creds"
                  className={inputCls}
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Expires In (hours)
                </label>
                <input
                  type="number"
                  min={1}
                  value={expiresHours}
                  onChange={(e) => setExpiresHours(e.target.value)}
                  className={inputCls}
                />
              </div>
            </div>
            <div className="flex justify-end">
              <button
                type="submit"
                disabled={creating}
                className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-4 py-2 text-xs font-medium text-white shadow-xs hover:bg-indigo-700 disabled:opacity-50 cursor-pointer"
              >
                <KeyRound className="h-3.5 w-3.5" />
                {creating ? 'Generating Keypair...' : 'Generate Keypair & Create Portal'}
              </button>
            </div>
          </form>
        </div>
      ) : (
        <div className="space-y-4">
          {statusMsg && (
            <div className="rounded-xl border border-indigo-200 bg-indigo-50 px-4 py-3 text-xs text-indigo-800 dark:border-indigo-500/40 dark:bg-indigo-500/15 dark:text-indigo-200">
              {statusMsg}
            </div>
          )}
          {collectError && (
            <div className="rounded-xl border border-red-300 bg-red-50 px-4 py-3 text-xs text-red-700 dark:border-red-500/40 dark:bg-red-500/15 dark:text-red-200">
              {collectError}
            </div>
          )}

          <form
            onSubmit={handleCollect}
            className="space-y-4 rounded-xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-700 dark:bg-slate-800"
          >
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
                Portal URL or Slug
              </label>
              <input
                type="text"
                required
                value={portalInput}
                onChange={(e) => setPortalInput(e.target.value)}
                placeholder="https://relay.company.com/r/abc123 or abc123"
                className={`${inputCls} font-mono text-xs`}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
                Your Private Key (auto-filled if created in this browser session)
              </label>
              <textarea
                rows={3}
                value={collectPrivKey}
                onChange={(e) => setCollectPrivKey(e.target.value)}
                placeholder="Paste your Base64 private key..."
                className="w-full rounded-lg border border-slate-300 bg-slate-50 p-3 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-indigo-600 focus:bg-white focus:outline-none focus:ring-2 focus:ring-indigo-500/20 dark:border-slate-600 dark:bg-slate-900 dark:text-slate-100"
              />
            </div>
            <div className="flex justify-end">
              <button
                type="submit"
                disabled={checking}
                className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-4 py-2 text-xs font-medium text-white shadow-xs hover:bg-indigo-700 disabled:opacity-50 cursor-pointer"
              >
                <Unlock className="h-3.5 w-3.5" />
                {checking ? 'Checking...' : 'Fetch & Decrypt Submission'}
              </button>
            </div>
          </form>

          {decryptedSecret && (
            <div className="space-y-2 rounded-xl border border-emerald-300 bg-white p-4 shadow-xs dark:border-emerald-500/40 dark:bg-slate-800">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold uppercase tracking-wider text-emerald-700 dark:text-emerald-400">
                  Decrypted Submission
                </span>
                <CopyButton value={decryptedSecret} label="Copy plaintext" />
              </div>
              <pre className="overflow-x-auto whitespace-pre-wrap break-words rounded-lg border border-slate-200 bg-slate-50 p-3 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100">
                {decryptedSecret}
              </pre>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
