import { useState } from 'react'
import { Flame, Lock, ShieldAlert, Unlock } from 'lucide-react'
import { api, APIError } from '../lib/api'
import { decryptSecret, encryptSecret } from '../lib/crypto'
import { CopyButton } from './CopyButton'

export function SecretsView() {
  const [tab, setTab] = useState<'create' | 'decrypt'>('create')

  // Create state
  const [plaintext, setPlaintext] = useState('')
  const [title, setTitle] = useState('')
  const [burnAfterRead, setBurnAfterRead] = useState(true)
  const [expiresHours, setExpiresHours] = useState('24')
  const [creating, setCreating] = useState(false)
  const [secretURL, setSecretURL] = useState('')
  const [createError, setCreateError] = useState('')

  // Decrypt state
  const [inputURL, setInputURL] = useState('')
  const [decrypting, setDecrypting] = useState(false)
  const [decryptedText, setDecryptedText] = useState('')
  const [decryptError, setDecryptError] = useState('')

  async function handleCreateSecret(e: React.FormEvent) {
    e.preventDefault()
    setCreating(true)
    setCreateError('')
    setSecretURL('')
    try {
      const encrypted = await encryptSecret(plaintext)
      const expiresAt = expiresHours
        ? new Date(Date.now() + Number(expiresHours) * 3600 * 1000).toISOString()
        : undefined

      const resp = await api.createSecret({
        ciphertext: encrypted.ciphertext,
        nonce: encrypted.nonce,
        cipher: 'aes-256-gcm',
        cipher_version: 1,
        destroy_after_read: burnAfterRead,
        title: title.trim() || undefined,
        expires_at: expiresAt,
      })

      setSecretURL(`${resp.url}#${encrypted.fragmentKey}`)
      setPlaintext('')
      setTitle('')
    } catch (err) {
      setCreateError(err instanceof APIError ? err.message : 'Failed to encrypt & store secret')
    } finally {
      setCreating(false)
    }
  }

  async function handleDecryptSecret(e: React.FormEvent) {
    e.preventDefault()
    setDecrypting(true)
    setDecryptError('')
    setDecryptedText('')
    try {
      const parsed = new URL(inputURL.trim())
      const key = parsed.hash.replace(/^#/, '')
      if (!key) {
        throw new Error('Missing decryption key in URL #fragment')
      }
      const segments = parsed.pathname.split('/').filter(Boolean)
      const slug = segments[segments.length - 1]
      if (!slug) {
        throw new Error('Could not extract secret slug from URL')
      }

      const payload = await api.fetchSecret(slug)
      const clear = await decryptSecret(payload.ciphertext, payload.nonce, key)
      setDecryptedText(clear)
    } catch (err) {
      if (err instanceof APIError) {
        setDecryptError(err.message)
      } else if (err instanceof Error) {
        setDecryptError(err.message)
      } else {
        setDecryptError('Failed to decrypt secret')
      }
    } finally {
      setDecrypting(false)
    }
  }

  return (
    <div className="max-w-3xl space-y-6">
      <div>
        <h2 className="text-xl font-semibold text-zinc-100">Zero-Knowledge Secrets</h2>
        <p className="text-sm text-zinc-400">
          Encrypted locally in your browser with AES-256-GCM. The decryption key stays in the URL{' '}
          <code className="text-zinc-300">#fragment</code> and is never sent to Relay.
        </p>
      </div>

      <div className="inline-flex rounded-lg border border-zinc-800 bg-zinc-900 p-1 text-xs">
        <button
          type="button"
          onClick={() => setTab('create')}
          className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition cursor-pointer ${
            tab === 'create' ? 'bg-zinc-800 text-zinc-100' : 'text-zinc-400 hover:text-zinc-200'
          }`}
        >
          <Lock className="h-3.5 w-3.5" />
          Encrypt & Share
        </button>
        <button
          type="button"
          onClick={() => setTab('decrypt')}
          className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition cursor-pointer ${
            tab === 'decrypt' ? 'bg-zinc-800 text-zinc-100' : 'text-zinc-400 hover:text-zinc-200'
          }`}
        >
          <Unlock className="h-3.5 w-3.5" />
          Open & Decrypt
        </button>
      </div>

      {tab === 'create' ? (
        <div className="space-y-4">
          {secretURL && (
            <div className="space-y-2 rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-sm text-amber-200">
              <div className="flex items-center gap-2 font-medium text-amber-300">
                <ShieldAlert className="h-4 w-4" />
                Copy this link now — the encryption key is not stored on the server.
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-zinc-950/70 p-2.5">
                <code className="break-all font-mono text-xs text-amber-100">{secretURL}</code>
                <CopyButton value={secretURL} label="Copy secret URL" />
              </div>
            </div>
          )}

          {createError && (
            <div className="rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-3 text-xs text-red-300">
              {createError}
            </div>
          )}

          <form
            onSubmit={handleCreateSecret}
            className="space-y-4 rounded-xl border border-zinc-800 bg-zinc-900/60 p-5"
          >
            <div>
              <label className="mb-1 block text-xs font-medium text-zinc-400">Secret Payload</label>
              <textarea
                required
                rows={6}
                value={plaintext}
                onChange={(e) => setPlaintext(e.target.value)}
                placeholder="API tokens, credentials, recovery keys..."
                className="w-full rounded-lg border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-indigo-500 focus:outline-none"
              />
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-medium text-zinc-400">Label (optional)</label>
                <input
                  type="text"
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder="Production DB Password"
                  className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-indigo-500 focus:outline-none"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-zinc-400">Expires In (hours)</label>
                <input
                  type="number"
                  min={1}
                  value={expiresHours}
                  onChange={(e) => setExpiresHours(e.target.value)}
                  className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 focus:border-indigo-500 focus:outline-none"
                />
              </div>
            </div>

            <label className="flex items-center gap-2.5 text-sm text-zinc-300 cursor-pointer">
              <input
                type="checkbox"
                checked={burnAfterRead}
                onChange={(e) => setBurnAfterRead(e.target.checked)}
                className="h-4 w-4 rounded border-zinc-700 bg-zinc-950 accent-indigo-600"
              />
              <Flame className="h-4 w-4 text-orange-400" />
              <span>Burn after first read (atomic one-time retrieval)</span>
            </label>

            <div className="flex justify-end">
              <button
                type="submit"
                disabled={creating}
                className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-4 py-2 text-xs font-medium text-white hover:bg-indigo-500 disabled:opacity-50 cursor-pointer"
              >
                <Lock className="h-3.5 w-3.5" />
                {creating ? 'Encrypting...' : 'Encrypt in browser & create link'}
              </button>
            </div>
          </form>
        </div>
      ) : (
        <div className="space-y-4">
          {decryptError && (
            <div className="rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-3 text-xs text-red-300">
              {decryptError}
            </div>
          )}

          <form
            onSubmit={handleDecryptSecret}
            className="space-y-4 rounded-xl border border-zinc-800 bg-zinc-900/60 p-5"
          >
            <div>
              <label className="mb-1 block text-xs font-medium text-zinc-400">
                Full Secret Link (including <code className="text-zinc-300">#key</code>)
              </label>
              <input
                type="url"
                required
                value={inputURL}
                onChange={(e) => setInputURL(e.target.value)}
                placeholder="https://relay.company.com/s/abc123#..."
                className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-indigo-500 focus:outline-none"
              />
            </div>
            <div className="flex justify-end">
              <button
                type="submit"
                disabled={decrypting}
                className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-4 py-2 text-xs font-medium text-white hover:bg-indigo-500 disabled:opacity-50 cursor-pointer"
              >
                <Unlock className="h-3.5 w-3.5" />
                {decrypting ? 'Fetching & Decrypting...' : 'Fetch & Decrypt Locally'}
              </button>
            </div>
          </form>

          {decryptedText && (
            <div className="space-y-2 rounded-xl border border-emerald-500/30 bg-zinc-900 p-4">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold uppercase tracking-wider text-emerald-400">
                  Decrypted Plaintext
                </span>
                <CopyButton value={decryptedText} label="Copy plaintext" />
              </div>
              <pre className="overflow-x-auto rounded-lg bg-zinc-950 p-3 font-mono text-xs text-zinc-100">
                {decryptedText}
              </pre>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
