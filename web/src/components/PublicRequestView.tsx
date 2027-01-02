import { useEffect, useState } from 'react'
import { CheckCircle2, Lock, Moon, ShieldCheck, Sun } from 'lucide-react'
import { api, APIError } from '../lib/api'
import { encryptForRequestPortal } from '../lib/crypto'
import type { Theme } from '../lib/theme'
import type { RequestPortalInfo } from '../lib/types'

interface PublicRequestViewProps {
  slug: string
  theme: Theme
  onToggleTheme: () => void
}

export function PublicRequestView({ slug, theme, onToggleTheme }: PublicRequestViewProps) {
  const [portal, setPortal] = useState<RequestPortalInfo | null>(null)
  const [loading, setLoading] = useState(true)
  const [secretText, setSecretText] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [submitted, setSubmitted] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    api
      .getRequestPortal(slug)
      .then((info) => {
        setPortal(info)
        if (info.fulfilled) setSubmitted(true)
      })
      .catch((err) => {
        setError(err instanceof APIError ? err.message : 'Request portal not found or expired.')
      })
      .finally(() => setLoading(false))
  }, [slug])

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    if (!portal) return
    setSubmitting(true)
    setError('')
    try {
      const encrypted = await encryptForRequestPortal(secretText, portal.public_key)
      await api.fulfillRequestPortal(slug, {
        payload: encrypted.payloadB64,
        encrypted_key: encrypted.ephemeralPubKeyB64,
        nonce: encrypted.nonceB64,
      })
      setSecretText('')
      setSubmitted(true)
    } catch (err) {
      setError(err instanceof APIError ? err.message : 'Failed to encrypt & submit secret')
    } finally {
      setSubmitting(false)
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
          <h1 className="text-xl font-semibold text-slate-900 dark:text-slate-100">Encrypted Drop Portal</h1>
          <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
            Your submission is encrypted locally with the requester&apos;s public key before leaving your browser.
          </p>
        </div>

        <div className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-700 dark:bg-slate-800">
          {loading ? (
            <div className="py-8 text-center text-sm text-slate-500 dark:text-slate-400">Loading portal...</div>
          ) : submitted ? (
            <div className="space-y-3 py-4 text-center">
              <CheckCircle2 className="mx-auto h-10 w-10 text-emerald-600 dark:text-emerald-400" />
              <div className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Encrypted Payload Submitted
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-300">
                This portal has been fulfilled and sealed. Only the requester&apos;s private key can decrypt it.
              </p>
            </div>
          ) : error && !portal ? (
            <div className="rounded-xl border border-red-300 bg-red-50 px-4 py-3 text-center text-xs text-red-700 dark:border-red-500/40 dark:bg-red-500/15 dark:text-red-200">
              {error}
            </div>
          ) : (
            <form onSubmit={handleSubmit} className="space-y-4">
              {error && (
                <div className="rounded-xl border border-red-300 bg-red-50 px-4 py-3 text-xs text-red-700 dark:border-red-500/40 dark:bg-red-500/15 dark:text-red-200">
                  {error}
                </div>
              )}
              <div>
                <label className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Secret / Credentials to Send
                </label>
                <textarea
                  required
                  rows={6}
                  value={secretText}
                  onChange={(e) => setSecretText(e.target.value)}
                  placeholder="Paste API key, password, or sensitive note..."
                  className="w-full rounded-lg border border-slate-300 bg-slate-50 p-3 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-indigo-600 focus:bg-white focus:outline-none focus:ring-2 focus:ring-indigo-500/20 dark:border-slate-600 dark:bg-slate-900 dark:text-slate-100"
                />
              </div>
              <button
                type="submit"
                disabled={submitting}
                className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-indigo-600 px-4 py-2.5 text-sm font-medium text-white shadow-xs hover:bg-indigo-700 disabled:opacity-50 cursor-pointer"
              >
                <Lock className="h-4 w-4" />
                {submitting ? 'Encrypting & Submitting...' : 'Encrypt in Browser & Submit'}
              </button>
            </form>
          )}
        </div>
      </div>
    </div>
  )
}
