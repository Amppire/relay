import { useRef, useState } from 'react'
import { Download, FileLock2, Flame, ShieldAlert, Upload } from 'lucide-react'
import { api, APIError } from '../lib/api'
import { decryptBytes, encryptBytes } from '../lib/crypto'
import { CopyButton } from './CopyButton'

const inputCls =
  'w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-indigo-600 focus:outline-none focus:ring-2 focus:ring-indigo-500/20 dark:border-slate-600 dark:bg-slate-900 dark:text-slate-100 dark:placeholder:text-slate-400'

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  return `${(n / (1024 * 1024)).toFixed(2)} MB`
}

export function FilesView() {
  const [tab, setTab] = useState<'upload' | 'download'>('upload')

  // Upload state
  const fileInputRef = useRef<HTMLInputElement | null>(null)
  const [file, setFile] = useState<File | null>(null)
  const [burnAfterRead, setBurnAfterRead] = useState(false)
  const [uploading, setUploading] = useState(false)
  const [shareURL, setShareURL] = useState('')
  const [uploadError, setUploadError] = useState('')

  // Download state
  const [downloadLink, setDownloadLink] = useState('')
  const [downloading, setDownloading] = useState(false)
  const [downloadMsg, setDownloadMsg] = useState('')
  const [downloadError, setDownloadError] = useState('')

  async function handleUpload(e: React.FormEvent) {
    e.preventDefault()
    if (!file) return
    setUploading(true)
    setUploadError('')
    setShareURL('')
    try {
      const plainBytes = new Uint8Array(await file.arrayBuffer())
      const encrypted = await encryptBytes(plainBytes)
      const resp = await api.uploadFile(file.name, encrypted.ciphertext, encrypted.nonce, burnAfterRead)
      setShareURL(`${resp.url}#${encrypted.fragmentKey}`)
      setFile(null)
      if (fileInputRef.current) fileInputRef.current.value = ''
    } catch (err) {
      setUploadError(err instanceof APIError ? err.message : 'Failed to encrypt & upload file')
    } finally {
      setUploading(false)
    }
  }

  async function handleDownload(e: React.FormEvent) {
    e.preventDefault()
    setDownloading(true)
    setDownloadError('')
    setDownloadMsg('')
    try {
      const parsed = new URL(downloadLink.trim())
      const key = parsed.hash.replace(/^#/, '')
      if (!key) {
        throw new Error('Missing decryption key in URL #fragment')
      }
      const segments = parsed.pathname.split('/').filter(Boolean)
      const slug = segments[segments.length - 1]
      if (!slug) {
        throw new Error('Could not extract file slug from URL')
      }

      const { bytes, nonce, filename } = await api.downloadFile(slug)
      if (!nonce) {
        throw new Error('Server did not return X-Relay-Nonce header for this file')
      }
      const plain = await decryptBytes(bytes, nonce, key)
      const blob = new Blob([plain.buffer.slice(plain.byteOffset, plain.byteOffset + plain.byteLength) as ArrayBuffer])
      const objURL = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = objURL
      a.download = filename
      document.body.appendChild(a)
      a.click()
      document.body.removeChild(a)
      URL.revokeObjectURL(objURL)
      setDownloadMsg(`Decrypted and downloaded "${filename}" (${formatBytes(plain.byteLength)}).`)
    } catch (err) {
      if (err instanceof APIError) {
        setDownloadError(err.message)
      } else if (err instanceof Error) {
        setDownloadError(err.message)
      } else {
        setDownloadError('Failed to decrypt file')
      }
    } finally {
      setDownloading(false)
    }
  }

  return (
    <div className="max-w-3xl space-y-6">
      <div>
        <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-100">Encrypted Files</h2>
        <p className="text-sm text-slate-600 dark:text-slate-300">
          Files are encrypted client-side with AES-256-GCM before upload. Only ciphertext is stored on disk or S3.
        </p>
      </div>

      <div className="inline-flex rounded-lg border border-slate-200 bg-slate-100 p-1 text-xs dark:border-slate-700 dark:bg-slate-800">
        <button
          type="button"
          onClick={() => setTab('upload')}
          className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition cursor-pointer ${
            tab === 'upload'
              ? 'bg-white text-slate-900 shadow-2xs dark:bg-slate-700 dark:text-white'
              : 'text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white'
          }`}
        >
          <Upload className="h-3.5 w-3.5" />
          Encrypt & Upload
        </button>
        <button
          type="button"
          onClick={() => setTab('download')}
          className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition cursor-pointer ${
            tab === 'download'
              ? 'bg-white text-slate-900 shadow-2xs dark:bg-slate-700 dark:text-white'
              : 'text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white'
          }`}
        >
          <Download className="h-3.5 w-3.5" />
          Decrypt & Download
        </button>
      </div>

      {tab === 'upload' ? (
        <div className="space-y-4">
          {shareURL && (
            <div className="space-y-2 rounded-xl border border-amber-300 bg-amber-50 p-4 text-sm text-amber-900 dark:border-amber-500/40 dark:bg-amber-500/15 dark:text-amber-100">
              <div className="flex items-center gap-2 font-medium text-amber-800 dark:text-amber-300">
                <ShieldAlert className="h-4 w-4" />
                Copy this link now — the decryption key is only in the URL fragment.
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-200 bg-white p-2.5 dark:border-amber-500/30 dark:bg-slate-900">
                <code className="break-all font-mono text-xs text-slate-900 dark:text-amber-100">{shareURL}</code>
                <CopyButton value={shareURL} label="Copy file URL" />
              </div>
            </div>
          )}

          {uploadError && (
            <div className="rounded-xl border border-red-300 bg-red-50 px-4 py-3 text-xs text-red-700 dark:border-red-500/40 dark:bg-red-500/15 dark:text-red-200">
              {uploadError}
            </div>
          )}

          <form
            onSubmit={handleUpload}
            className="space-y-4 rounded-xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-700 dark:bg-slate-800"
          >
            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                Select File to Encrypt
              </label>
              <label className="flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed border-slate-300 bg-slate-50 px-6 py-8 text-center transition hover:border-indigo-500 hover:bg-indigo-50/40 dark:border-slate-600 dark:bg-slate-900 dark:hover:border-indigo-400">
                <FileLock2 className="mb-2 h-8 w-8 text-indigo-600 dark:text-indigo-400" />
                {file ? (
                  <div>
                    <div className="text-sm font-medium text-slate-900 dark:text-slate-100">{file.name}</div>
                    <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">{formatBytes(file.size)}</div>
                  </div>
                ) : (
                  <div>
                    <div className="text-sm font-medium text-slate-700 dark:text-slate-200">
                      Click to choose a file
                    </div>
                    <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                      Encrypted in-browser before leaving your device
                    </div>
                  </div>
                )}
                <input
                  ref={fileInputRef}
                  type="file"
                  className="hidden"
                  onChange={(e) => setFile(e.target.files?.[0] || null)}
                />
              </label>
            </div>

            <label className="flex items-center gap-2.5 text-sm text-slate-700 dark:text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={burnAfterRead}
                onChange={(e) => setBurnAfterRead(e.target.checked)}
                className="h-4 w-4 rounded accent-indigo-600"
              />
              <Flame className="h-4 w-4 text-orange-500" />
              <span>Single download only (burn after read)</span>
            </label>

            <div className="flex justify-end">
              <button
                type="submit"
                disabled={uploading || !file}
                className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-4 py-2 text-xs font-medium text-white shadow-xs hover:bg-indigo-700 disabled:opacity-50 cursor-pointer"
              >
                <Upload className="h-3.5 w-3.5" />
                {uploading ? 'Encrypting & Uploading...' : 'Encrypt & Upload File'}
              </button>
            </div>
          </form>
        </div>
      ) : (
        <div className="space-y-4">
          {downloadMsg && (
            <div className="rounded-xl border border-emerald-300 bg-emerald-50 px-4 py-3 text-xs text-emerald-800 dark:border-emerald-500/40 dark:bg-emerald-500/15 dark:text-emerald-200">
              {downloadMsg}
            </div>
          )}
          {downloadError && (
            <div className="rounded-xl border border-red-300 bg-red-50 px-4 py-3 text-xs text-red-700 dark:border-red-500/40 dark:bg-red-500/15 dark:text-red-200">
              {downloadError}
            </div>
          )}

          <form
            onSubmit={handleDownload}
            className="space-y-4 rounded-xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-700 dark:bg-slate-800"
          >
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
                Encrypted File Link (including <code className="font-mono">#key</code>)
              </label>
              <input
                type="url"
                required
                value={downloadLink}
                onChange={(e) => setDownloadLink(e.target.value)}
                placeholder="https://relay.company.com/f/abc123#..."
                className={`${inputCls} font-mono text-xs`}
              />
            </div>
            <div className="flex justify-end">
              <button
                type="submit"
                disabled={downloading}
                className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-4 py-2 text-xs font-medium text-white shadow-xs hover:bg-indigo-700 disabled:opacity-50 cursor-pointer"
              >
                <Download className="h-3.5 w-3.5" />
                {downloading ? 'Downloading & Decrypting...' : 'Download & Decrypt Locally'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  )
}
