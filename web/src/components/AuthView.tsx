import { useEffect, useState } from 'react'
import { KeyRound, Lock, ShieldCheck } from 'lucide-react'
import { api, APIError, getAPIBaseURL } from '../lib/api'
import type { User } from '../lib/types'

interface AuthViewProps {
  onAuthenticated: (user: User) => void
}

export function AuthView({ onAuthenticated }: AuthViewProps) {
  const [mode, setMode] = useState<'login' | 'register'>('login')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [name, setName] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const [oidcProviders, setOidcProviders] = useState<string[]>([])

  useEffect(() => {
    api.listOIDCProviders().then(setOidcProviders).catch(() => {})
  }, [])

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    setError('')
    setLoading(true)
    try {
      const res =
        mode === 'login'
          ? await api.login(email, password)
          : await api.register(email, password, name)
      onAuthenticated(res.user)
    } catch (err) {
      setError(err instanceof APIError ? err.message : 'Authentication failed')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-zinc-950 px-4 py-12">
      <div className="w-full max-w-md space-y-6">
        <div className="flex flex-col items-center text-center">
          <div className="mb-4 flex h-12 w-12 items-center justify-center rounded-xl border border-indigo-500/30 bg-indigo-500/10 text-indigo-400">
            <ShieldCheck className="h-6 w-6" />
          </div>
          <h1 className="text-2xl font-semibold tracking-tight text-zinc-100">Relay Console</h1>
          <p className="mt-1 text-sm text-zinc-400">
            Secure link, paste, and zero-knowledge secret management
          </p>
        </div>

        <div className="rounded-2xl border border-zinc-800 bg-zinc-900/70 p-6 shadow-xl backdrop-blur">
          <div className="mb-6 grid grid-cols-2 rounded-lg bg-zinc-950/70 p-1 text-sm">
            <button
              type="button"
              onClick={() => {
                setMode('login')
                setError('')
              }}
              className={`rounded-md py-1.5 font-medium transition cursor-pointer ${
                mode === 'login'
                  ? 'bg-zinc-800 text-zinc-100 shadow-sm'
                  : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              Sign in
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('register')
                setError('')
              }}
              className={`rounded-md py-1.5 font-medium transition cursor-pointer ${
                mode === 'register'
                  ? 'bg-zinc-800 text-zinc-100 shadow-sm'
                  : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              Create account
            </button>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            {mode === 'register' && (
              <div>
                <label className="mb-1.5 block text-xs font-medium text-zinc-400">Name</label>
                <input
                  type="text"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Alex Rivera"
                  className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-indigo-500 focus:outline-none"
                />
              </div>
            )}

            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-400">Email</label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@company.com"
                className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-indigo-500 focus:outline-none"
              />
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-400">Password</label>
              <input
                type="password"
                required
                minLength={mode === 'register' ? 8 : 1}
                maxLength={72}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={mode === 'register' ? 'At least 8 characters' : '••••••••'}
                className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-indigo-500 focus:outline-none"
              />
            </div>

            {error && (
              <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-300">
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={loading}
              className="flex w-full items-center justify-center gap-2 rounded-lg bg-indigo-600 px-4 py-2.5 text-sm font-medium text-white transition hover:bg-indigo-500 disabled:opacity-50 cursor-pointer"
            >
              <Lock className="h-4 w-4" />
              {loading
                ? 'Authenticating...'
                : mode === 'login'
                  ? 'Sign in with session cookie'
                  : 'Create workspace account'}
            </button>
          </form>

          {oidcProviders.length > 0 && (
            <div className="mt-6">
              <div className="relative mb-4 flex items-center">
                <div className="flex-grow border-t border-zinc-800" />
                <span className="mx-3 text-xs uppercase tracking-wider text-zinc-500">Or continue with SSO</span>
                <div className="flex-grow border-t border-zinc-800" />
              </div>
              <div className="space-y-2">
                {oidcProviders.map((provider) => (
                  <a
                    key={provider}
                    href={`${getAPIBaseURL()}/api/v1/auth/oidc/${encodeURIComponent(provider)}/login`}
                    className="flex w-full items-center justify-center gap-2 rounded-lg border border-zinc-700 bg-zinc-800/60 px-4 py-2 text-sm font-medium capitalize text-zinc-200 transition hover:bg-zinc-800"
                  >
                    <KeyRound className="h-4 w-4 text-indigo-400" />
                    Continue with {provider}
                  </a>
                ))}
              </div>
            </div>
          )}
        </div>

        <p className="text-center text-xs text-zinc-500">
          Sessions use <code className="text-zinc-400">HttpOnly</code> cookies + per-session{' '}
          <code className="text-zinc-400">X-CSRF-Token</code> verification.
        </p>
      </div>
    </div>
  )
}
