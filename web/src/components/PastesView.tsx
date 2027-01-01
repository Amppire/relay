import { useState } from 'react'
import { FileCode2, ExternalLink } from 'lucide-react'
import { api, APIError } from '../lib/api'
import type { CreatePasteResponse } from '../lib/types'
import { CopyButton } from './CopyButton'

export function PastesView() {
  const [title, setTitle] = useState('')
  const [format, setFormat] = useState<'plaintext' | 'markdown' | 'code'>('code')
  const [language, setLanguage] = useState('go')
  const [slug, setSlug] = useState('')
  const [expiresHours, setExpiresHours] = useState('')
  const [content, setContent] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState<CreatePasteResponse | null>(null)

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    setLoading(true)
    setError('')
    try {
      const expiresAt = expiresHours
        ? new Date(Date.now() + Number(expiresHours) * 3600 * 1000).toISOString()
        : undefined
      const resp = await api.createPaste({
        title: title.trim() || undefined,
        format,
        language: format === 'code' ? language.trim() || undefined : undefined,
        slug: slug.trim() || undefined,
        expires_at: expiresAt,
        content,
        line_numbers: true,
        raw_enabled: true,
      })
      setResult(resp)
      setContent('')
      setTitle('')
      setSlug('')
    } catch (err) {
      setError(err instanceof APIError ? err.message : 'Failed to create paste')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="max-w-3xl space-y-6">
      <div>
        <h2 className="text-xl font-semibold text-zinc-100">Pastes</h2>
        <p className="text-sm text-zinc-400">
          Share formatted code snippets, logs, or markdown with clean raw export URLs.
        </p>
      </div>

      {result && (
        <div className="space-y-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-4 text-sm text-emerald-200">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <FileCode2 className="h-4 w-4 text-emerald-400" />
              <span>Shareable URL:</span>
              <a
                href={result.url}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1 font-mono text-xs text-emerald-300 underline"
              >
                {result.url}
                <ExternalLink className="h-3 w-3" />
              </a>
            </div>
            <CopyButton value={result.url} label="Copy URL" />
          </div>
          {result.raw_url && (
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-emerald-300/80">
              <span>
                Raw: <code className="font-mono">{result.raw_url}</code>
              </span>
              <CopyButton value={result.raw_url} label="Copy Raw" />
            </div>
          )}
        </div>
      )}

      {error && (
        <div className="rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-3 text-xs text-red-300">
          {error}
        </div>
      )}

      <form onSubmit={handleSubmit} className="space-y-4 rounded-xl border border-zinc-800 bg-zinc-900/60 p-5">
        <div className="grid gap-4 sm:grid-cols-3">
          <div>
            <label className="mb-1 block text-xs font-medium text-zinc-400">Title (optional)</label>
            <input
              type="text"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="deploy-config.yaml"
              className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-indigo-500 focus:outline-none"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-zinc-400">Format</label>
            <select
              value={format}
              onChange={(e) => setFormat(e.target.value as 'plaintext' | 'markdown' | 'code')}
              className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 focus:border-indigo-500 focus:outline-none"
            >
              <option value="code">Code</option>
              <option value="markdown">Markdown</option>
              <option value="plaintext">Plaintext</option>
            </select>
          </div>
          {format === 'code' ? (
            <div>
              <label className="mb-1 block text-xs font-medium text-zinc-400">Language</label>
              <input
                type="text"
                value={language}
                onChange={(e) => setLanguage(e.target.value)}
                placeholder="go, ts, yaml, sql..."
                className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 focus:border-indigo-500 focus:outline-none"
              />
            </div>
          ) : (
            <div>
              <label className="mb-1 block text-xs font-medium text-zinc-400">Custom Slug</label>
              <input
                type="text"
                value={slug}
                onChange={(e) => setSlug(e.target.value)}
                placeholder="optional"
                className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 focus:border-indigo-500 focus:outline-none"
              />
            </div>
          )}
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          {format === 'code' && (
            <div>
              <label className="mb-1 block text-xs font-medium text-zinc-400">Custom Slug (optional)</label>
              <input
                type="text"
                value={slug}
                onChange={(e) => setSlug(e.target.value)}
                placeholder="incident-logs"
                className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-indigo-500 focus:outline-none"
              />
            </div>
          )}
          <div>
            <label className="mb-1 block text-xs font-medium text-zinc-400">Expires In (hours, optional)</label>
            <input
              type="number"
              min={1}
              value={expiresHours}
              onChange={(e) => setExpiresHours(e.target.value)}
              placeholder="Never"
              className="w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-indigo-500 focus:outline-none"
            />
          </div>
        </div>

        <div>
          <label className="mb-1 block text-xs font-medium text-zinc-400">Content</label>
          <textarea
            required
            rows={10}
            value={content}
            onChange={(e) => setContent(e.target.value)}
            placeholder="Paste text, code, or markdown here..."
            className="w-full rounded-lg border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={loading}
            className="rounded-lg bg-indigo-600 px-4 py-2 text-xs font-medium text-white hover:bg-indigo-500 disabled:opacity-50 cursor-pointer"
          >
            {loading ? 'Creating...' : 'Create paste'}
          </button>
        </div>
      </form>
    </div>
  )
}
