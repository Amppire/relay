import type {
  APIKey,
  AuditEvent,
  AuthResponse,
  CreateAPIKeyResponse,
  CreateLinkRequest,
  CreateLinkResponse,
  CreatePasteRequest,
  CreatePasteResponse,
  CreateRequestPortalRequest,
  CreateSecretRequest,
  CreateSecretResponse,
  CustomDomain,
  LinkItem,
  LinkStats,
  MeResponse,
  Policy,
  PolicyRule,
  RequestPortalInfo,
  SecretPayloadResponse,
  UpdateLinkRequest,
  UploadFileResponse,
  Webhook,
  WorkspaceMember,
  WorkspaceRole,
} from './types'

const BASE_URL = (import.meta.env.VITE_API_URL || '').replace(/\/$/, '')

let csrfToken = ''

export function setCSRFToken(token: string) {
  csrfToken = token
}

export function getAPIBaseURL() {
  return BASE_URL
}

export class APIError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

async function refreshCSRFToken(): Promise<string> {
  try {
    const res = await fetch(`${BASE_URL}/api/v1/auth/me`, {
      method: 'GET',
      credentials: 'include',
    })
    if (!res.ok) return ''
    const data = (await res.json()) as { csrf_token?: string }
    if (data.csrf_token) {
      csrfToken = data.csrf_token
      return csrfToken
    }
  } catch {
    // ignore network errors here; main request will surface them
  }
  return ''
}

async function ensureCSRFToken(path: string): Promise<string> {
  if (csrfToken) return csrfToken
  if (path === '/api/v1/auth/login' || path === '/api/v1/auth/register') {
    return ''
  }
  return refreshCSRFToken()
}

async function request<T>(path: string, init: RequestInit = {}, retriedCSRF = false): Promise<T> {
  const method = (init.method || 'GET').toUpperCase()
  const isMutating = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)
  const headers = new Headers(init.headers)

  if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }

  if (isMutating) {
    const token = await ensureCSRFToken(path)
    if (token) {
      headers.set('X-CSRF-Token', token)
    }
  }

  const res = await fetch(`${BASE_URL}${path}`, {
    ...init,
    method,
    headers,
    credentials: 'include',
  })

  if (res.status === 204) {
    return undefined as T
  }

  const text = await res.text()
  let data: unknown = null
  if (text) {
    try {
      data = JSON.parse(text)
    } catch {
      data = { error: text }
    }
  }

  if (!res.ok) {
    const msg =
      typeof data === 'object' && data !== null && 'error' in data
        ? String((data as { error: unknown }).error)
        : `Request failed (${res.status})`

    if (
      res.status === 403 &&
      isMutating &&
      !retriedCSRF &&
      msg.toLowerCase().includes('csrf')
    ) {
      const fresh = await refreshCSRFToken()
      if (fresh) {
        return request<T>(path, init, true)
      }
    }

    throw new APIError(res.status, msg)
  }

  return data as T
}

export const api = {
  // Auth
  async me(): Promise<MeResponse> {
    const res = await request<MeResponse>('/api/v1/auth/me')
    setCSRFToken(res.csrf_token)
    return res
  },
  async login(email: string, password: string): Promise<AuthResponse> {
    const res = await request<AuthResponse>('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    })
    setCSRFToken(res.csrf_token)
    return res
  },
  async register(email: string, password: string, name: string): Promise<AuthResponse> {
    const res = await request<AuthResponse>('/api/v1/auth/register', {
      method: 'POST',
      body: JSON.stringify({ email, password, name }),
    })
    setCSRFToken(res.csrf_token)
    return res
  },
  async logout(): Promise<void> {
    await request('/api/v1/auth/logout', { method: 'POST' })
    setCSRFToken('')
  },
  async listOIDCProviders(): Promise<string[]> {
    const res = await request<{ providers: string[] }>('/api/v1/auth/oidc/providers')
    return res.providers || []
  },

  // Links
  listLinks(): Promise<LinkItem[]> {
    return request<LinkItem[]>('/api/v1/links')
  },
  createLink(body: CreateLinkRequest): Promise<CreateLinkResponse> {
    return request<CreateLinkResponse>('/api/v1/links', {
      method: 'POST',
      body: JSON.stringify(body),
    })
  },
  updateLink(id: string, body: UpdateLinkRequest): Promise<LinkItem> {
    return request<LinkItem>(`/api/v1/links/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
    })
  },
  deleteLink(id: string): Promise<void> {
    return request<void>(`/api/v1/links/${id}`, { method: 'DELETE' })
  },
  getLinkStats(id: string): Promise<LinkStats> {
    return request<LinkStats>(`/api/v1/links/${id}/stats`)
  },

  // Pastes
  createPaste(body: CreatePasteRequest): Promise<CreatePasteResponse> {
    return request<CreatePasteResponse>('/api/v1/pastes', {
      method: 'POST',
      body: JSON.stringify(body),
    })
  },

  // Secrets
  createSecret(body: CreateSecretRequest): Promise<CreateSecretResponse> {
    return request<CreateSecretResponse>('/api/v1/secrets', {
      method: 'POST',
      body: JSON.stringify(body),
    })
  },
  fetchSecret(slug: string): Promise<SecretPayloadResponse> {
    return request<SecretPayloadResponse>(`/api/v1/secrets/${encodeURIComponent(slug)}`)
  },

  // Policies
  async listPolicies(): Promise<Policy[]> {
    const res = await request<{ policies: Policy[] }>('/api/v1/policies')
    return res.policies || []
  },
  createPolicy(name: string, description: string, rules: PolicyRule): Promise<Policy> {
    return request<Policy>('/api/v1/policies', {
      method: 'POST',
      body: JSON.stringify({ name, description, rules }),
    })
  },
  deletePolicy(id: string): Promise<void> {
    return request<void>(`/api/v1/policies/${id}`, { method: 'DELETE' })
  },

  // API Keys
  async listAPIKeys(): Promise<APIKey[]> {
    const res = await request<{ api_keys: APIKey[] }>('/api/v1/api-keys')
    return res.api_keys || []
  },
  createAPIKey(name: string, scopes: string[]): Promise<CreateAPIKeyResponse> {
    return request<CreateAPIKeyResponse>('/api/v1/api-keys', {
      method: 'POST',
      body: JSON.stringify({ name, scopes }),
    })
  },
  revokeAPIKey(id: string): Promise<void> {
    return request<void>(`/api/v1/api-keys/${id}`, { method: 'DELETE' })
  },

  // Webhooks
  async listWebhooks(): Promise<Webhook[]> {
    const res = await request<{ webhooks: Webhook[] }>('/api/v1/webhooks')
    return res.webhooks || []
  },
  createWebhook(url: string, events: string[], secret?: string): Promise<Webhook> {
    return request<Webhook>('/api/v1/webhooks', {
      method: 'POST',
      body: JSON.stringify({ url, events, secret: secret || undefined }),
    })
  },
  deleteWebhook(id: string): Promise<void> {
    return request<void>(`/api/v1/webhooks/${id}`, { method: 'DELETE' })
  },

  // Audit
  async listAuditLogs(): Promise<AuditEvent[]> {
    const res = await request<{ events?: AuditEvent[] } | AuditEvent[]>('/api/v1/audit')
    if (Array.isArray(res)) return res
    return res.events || []
  },

  // Encrypted Files
  async uploadFile(
    filename: string,
    ciphertext: Uint8Array,
    nonceB64: string,
    burnAfterRead: boolean,
  ): Promise<UploadFileResponse> {
    const headers = new Headers({
      'Content-Type': 'application/octet-stream',
      'X-Relay-Filename': filename,
      'X-Relay-Nonce': nonceB64,
      'X-Relay-Burn-After-Read': burnAfterRead ? 'true' : 'false',
    })
    const token = await ensureCSRFToken('/api/v1/files')
    if (token) {
      headers.set('X-CSRF-Token', token)
    }
    const res = await fetch(`${BASE_URL}/api/v1/files`, {
      method: 'POST',
      headers,
      body: ciphertext.buffer.slice(ciphertext.byteOffset, ciphertext.byteOffset + ciphertext.byteLength) as ArrayBuffer,
      credentials: 'include',
    })
    const data = await res.json().catch(() => ({}))
    if (!res.ok) {
      throw new APIError(res.status, data.error || `Upload failed (${res.status})`)
    }
    return data as UploadFileResponse
  },

  async downloadFile(slug: string): Promise<{ bytes: Uint8Array; nonce: string; filename: string }> {
    const res = await fetch(`${BASE_URL}/f/${encodeURIComponent(slug)}`)
    if (!res.ok) {
      throw new APIError(res.status, res.status === 404 ? 'File not found or expired' : `Download failed (${res.status})`)
    }
    const buf = await res.arrayBuffer()
    const nonce = res.headers.get('X-Relay-Nonce') || ''
    const filename = res.headers.get('X-Relay-Filename') || 'decrypted.bin'
    return { bytes: new Uint8Array(buf), nonce, filename }
  },

  // Asymmetric Request Portals
  createRequestPortal(body: CreateRequestPortalRequest): Promise<{ url: string }> {
    return request<{ url: string }>('/api/v1/requests', {
      method: 'POST',
      body: JSON.stringify(body),
    })
  },
  getRequestPortal(slug: string): Promise<RequestPortalInfo> {
    return request<RequestPortalInfo>(`/api/v1/requests/${encodeURIComponent(slug)}`)
  },
  fulfillRequestPortal(
    slug: string,
    payload: { payload: string; encrypted_key: string; nonce: string },
  ): Promise<{ status: string }> {
    return request<{ status: string }>(`/api/v1/requests/${encodeURIComponent(slug)}/fulfill`, {
      method: 'POST',
      body: JSON.stringify(payload),
    })
  },

  // Workspace Members
  async listMembers(): Promise<WorkspaceMember[]> {
    const res = await request<{ members: WorkspaceMember[] }>('/api/v1/workspace/members')
    return res.members || []
  },
  addMember(email: string, role: WorkspaceRole): Promise<WorkspaceMember> {
    return request<WorkspaceMember>('/api/v1/workspace/members', {
      method: 'POST',
      body: JSON.stringify({ email, role }),
    })
  },
  updateMemberRole(id: string, role: WorkspaceRole): Promise<void> {
    return request<void>(`/api/v1/workspace/members/${id}`, {
      method: 'PATCH',
      body: JSON.stringify({ role }),
    })
  },
  removeMember(id: string): Promise<void> {
    return request<void>(`/api/v1/workspace/members/${id}`, { method: 'DELETE' })
  },

  // Custom Domains
  async listDomains(): Promise<CustomDomain[]> {
    const res = await request<{ domains: CustomDomain[] }>('/api/v1/domains')
    return res.domains || []
  },
  createDomain(hostname: string): Promise<CustomDomain> {
    return request<CustomDomain>('/api/v1/domains', {
      method: 'POST',
      body: JSON.stringify({ hostname }),
    })
  },
  deleteDomain(id: string): Promise<void> {
    return request<void>(`/api/v1/domains/${id}`, { method: 'DELETE' })
  },
}
