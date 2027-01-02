import { useState } from 'react'
import { Flame, Lock, Moon, ShieldAlert, ShieldCheck, Sun, Unlock } from 'lucide-react'
import { api, APIError } from '../lib/api'
import { decryptSecret } from '../lib/crypto'
import type { Theme } from '../lib/theme'
import { CopyButton } from './CopyButton'

interface PublicSecretViewProps {
  slug: string
  theme: Theme
  onToggleTheme: () => void
}

export function PublicSecretView({ slug, theme, onToggleTheme }: PublicSecretViewProps) {
  const [loading, setLoading] = useState(false)
  const [plaintext, setPlaintext] = useState('')
  const [error, setError] = useState('')
  const [revealed, setRevealed] = useState(false)

  const fragmentKey = window.location.hash.replace(/^#/, '')

  async function handleReveal() {
    if (!fragmentKey) {
      setError('Missing decryption key in URL #fragment. Ask the sender for the complete link.')
      return
    }
    setLoading(true)
    setError('')
    try {
      const payload = await api.fetchSecret(slug)
      const clear = await decryptSecret(payload.ciphertext, payload.nonce, fragmentKey)
      setPlaintext(clear)
      setRevealed(true)
    } catch (err) {
      if (err instanceof APIError) {
        if (err.status === 410) {
          setError('This secret has already been viewed and permanently destroyed.')
        } else if (err.status === 404) {
          setError('Secret not found or expired.')
        } else {
          setError(err.message)
        }
      } else {
        setError('Decryption failed. The key in the URL fragment may be invalid or corrupted.')
      }
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="relative flex min-h-screen items-center justify-center bg-slate-50 px-4 py-12 dark:bg-slate-900">
      <button
        type="button"
        onClick={onToggleTheme}
        className="absolute right-5 top-5 inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 shadow-2xs hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700 cursor-pointer"
      >
        {theme === 'light' ? <Moon className="h-3.5 w-3.5" /> : <Sun className="h-3.5 w-3.5" />}
        {theme === 'light' ? 'Dark' : 'Light'}
      </button>

      <div className="w-full max-w-lg space-y-6">
        <div className="flex flex-col items-center text-center">
          <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-xl border border-indigo-200 bg-indigo-50 text-indigo-600 dark:border-indigo-500/40 dark:bg-indigo-500/15 dark:text-indigo-400">
            <ShieldCheck className="h-6 w-6" />
          </div>
          <h1 className="text-xl font-semibold text-slate-900 dark:text-slate-100">Zero-Knowledge Secret</h1>
          <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
            Decrypted locally in your browser. Relay never sees the plaintext or key.
          </p>
        </div>

        <div className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-700 dark:bg-slate-800">
          {!revealed ? (
            <div className="space-y-4 text-center">
              {!fragmentKey ? (
                <div className="rounded-xl border border-amber-300 bg-amber-50 p-4 text-xs text-amber-800 dark:border-amber-500/40 dark:bg-amber-500/15 dark:text-amber-200">
                  <ShieldAlert className="mx-auto mb-2 h-5 w-5" />
                  This link is missing the <code className="font-mono">#key</code> fragment required to decrypt it.
                </div>
              ) : (
                <div className="rounded-xl border border-slate-200 bg-slate-50 p-4 text-xs text-slate-600 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300">
                  <Flame className="mx-auto mb-2 h-5 w-5 text-orange-500" />
                  If burn-after-read is enabled, revealing this secret will permanently destroy it on the server.
                </div>
              )}

              {error && (
                <div className="rounded-xl border border-red-300 bg-red-50 px-4 py-3 text-xs text-red-700 dark:border-red-500/40 dark:bg-red-500/15 dark:text-red-200">
                  {error}
                </div>
              )}

              <button
                type="button"
                disabled={loading || !fragmentKey}
                onClick={handleReveal}
                className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-indigo-600 px-4 py-2.5 text-sm font-medium text-white shadow-xs hover:bg-indigo-700 disabled:opacity-50 cursor-pointer"
              >
                {loading ? <Lock className="h-4 w-4 animate-pulse" /> : <Unlock className="h-4 w-4" />}
                {loading ? 'Fetching & Decrypting...' : 'Reveal & Decrypt Secret'}
              </button>
            </div>
          ) : (
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold uppercase tracking-wider text-emerald-700 dark:text-emerald-400">
                  Decrypted Payload
                </span>
                <CopyButton value={plaintext} label="Copy secret" />
              </div>
              <pre className="max-h-80 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-slate-200 bg-slate-50 p-4 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100">
                {plaintext}
              </pre>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                Save this somewhere safe before closing this tab.
              </p>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
