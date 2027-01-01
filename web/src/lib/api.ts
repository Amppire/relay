import type {
  APIKey,
  AuditEvent,
  AuthResponse,
  CreateAPIKeyResponse,
  CreateLinkRequest,
  CreateLinkResponse,
  CreatePasteRequest,
  CreatePasteResponse,
  CreateSecretRequest,
  CreateSecretResponse,
  LinkItem,
  LinkStats,
  MeResponse,
  Policy,
  PolicyRule,
  SecretPayloadResponse,
  UpdateLinkRequest,
  Webhook,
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

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method || 'GET').toUpperCase()
  const headers = new Headers(init.headers)

  if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }

  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method) && csrfToken) {
    headers.set('X-CSRF-Token', csrfToken)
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
}
