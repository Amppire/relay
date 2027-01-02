import { useState } from 'react'
import { ExternalLink, FileCode2 } from 'lucide-react'
import { api, APIError } from '../lib/api'
import type { CreatePasteResponse } from '../lib/types'
import { CopyButton } from './CopyButton'

const CODE_LANGUAGES: { value: string; label: string }[] = [
  { value: 'go', label: 'Go' },
  { value: 'typescript', label: 'TypeScript' },
  { value: 'javascript', label: 'JavaScript' },
  { value: 'python', label: 'Python' },
  { value: 'rust', label: 'Rust' },
  { value: 'java', label: 'Java' },
  { value: 'c', label: 'C' },
  { value: 'cpp', label: 'C++' },
  { value: 'csharp', label: 'C#' },
  { value: 'ruby', label: 'Ruby' },
  { value: 'php', label: 'PHP' },
  { value: 'swift', label: 'Swift' },
  { value: 'kotlin', label: 'Kotlin' },
  { value: 'bash', label: 'Bash / Shell' },
  { value: 'sql', label: 'SQL' },
  { value: 'json', label: 'JSON' },
  { value: 'yaml', label: 'YAML' },
  { value: 'toml', label: 'TOML' },
  { value: 'xml', label: 'XML' },
  { value: 'html', label: 'HTML' },
  { value: 'css', label: 'CSS' },
  { value: 'dockerfile', label: 'Dockerfile' },
  { value: 'graphql', label: 'GraphQL' },
  { value: 'diff', label: 'Diff' },
  { value: 'ini', label: 'INI / Env' },
]

const inputCls =
  'w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-indigo-600 focus:outline-none focus:ring-2 focus:ring-indigo-500/20 dark:border-slate-600 dark:bg-slate-900 dark:text-slate-100 dark:placeholder:text-slate-400'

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
        <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-100">Pastes</h2>
        <p className="text-sm text-slate-600 dark:text-slate-300">
          Share formatted code snippets, logs, or markdown with clean raw export URLs.
        </p>
      </div>

      {result && (
        <div className="space-y-2 rounded-xl border border-emerald-300 bg-emerald-50 p-4 text-sm text-emerald-900 dark:border-emerald-500/40 dark:bg-emerald-500/15 dark:text-emerald-100">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <FileCode2 className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
              <span>Shareable URL:</span>
              <a
                href={result.url}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1 font-mono text-xs text-emerald-800 underline dark:text-emerald-300"
              >
                {result.url}
                <ExternalLink className="h-3 w-3" />
              </a>
            </div>
            <CopyButton value={result.url} label="Copy URL" />
          </div>
          {result.raw_url && (
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-emerald-800 dark:text-emerald-200">
              <span>
                Raw: <code className="font-mono">{result.raw_url}</code>
              </span>
              <CopyButton value={result.raw_url} label="Copy Raw" />
            </div>
          )}
        </div>
      )}

      {error && (
        <div className="rounded-xl border border-red-300 bg-red-50 px-4 py-3 text-xs text-red-700 dark:border-red-500/40 dark:bg-red-500/15 dark:text-red-200">
          {error}
        </div>
      )}

      <form
        onSubmit={handleSubmit}
        className="space-y-4 rounded-xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-700 dark:bg-slate-800"
      >
        <div className="grid gap-4 sm:grid-cols-3">
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
              Title (optional)
            </label>
            <input
              type="text"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="deploy-config.yaml"
              className={inputCls}
            />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">Format</label>
            <select
              value={format}
              onChange={(e) => setFormat(e.target.value as 'plaintext' | 'markdown' | 'code')}
              className={inputCls}
            >
              <option value="code">Code</option>
              <option value="markdown">Markdown</option>
              <option value="plaintext">Plaintext</option>
            </select>
          </div>
          {format === 'code' ? (
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">Language</label>
              <select
                value={language}
                onChange={(e) => setLanguage(e.target.value)}
                className={inputCls}
              >
                {CODE_LANGUAGES.map((lang) => (
                  <option key={lang.value} value={lang.value}>
                    {lang.label}
                  </option>
                ))}
              </select>
            </div>
          ) : (
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">Custom Slug</label>
              <input
                type="text"
                value={slug}
                onChange={(e) => setSlug(e.target.value)}
                placeholder="optional"
                className={inputCls}
              />
            </div>
          )}
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          {format === 'code' && (
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
                Custom Slug (optional)
              </label>
              <input
                type="text"
                value={slug}
                onChange={(e) => setSlug(e.target.value)}
                placeholder="incident-logs"
                className={inputCls}
              />
            </div>
          )}
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
              Expires In (hours, optional)
            </label>
            <input
              type="number"
              min={1}
              value={expiresHours}
              onChange={(e) => setExpiresHours(e.target.value)}
              placeholder="Never"
              className={inputCls}
            />
          </div>
        </div>

        <div>
          <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">Content</label>
          <textarea
            required
            rows={10}
            value={content}
            onChange={(e) => setContent(e.target.value)}
            placeholder="Paste text, code, or markdown here..."
            className="w-full rounded-lg border border-slate-300 bg-slate-50 p-3 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-indigo-600 focus:bg-white focus:outline-none focus:ring-2 focus:ring-indigo-500/20 dark:border-slate-600 dark:bg-slate-900 dark:text-slate-100 dark:placeholder:text-slate-400"
          />
        </div>

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={loading}
            className="rounded-lg bg-indigo-600 px-4 py-2 text-xs font-medium text-white shadow-xs hover:bg-indigo-700 disabled:opacity-50 cursor-pointer"
          >
            {loading ? 'Creating...' : 'Create paste'}
          </button>
        </div>
      </form>
    </div>
  )
}
