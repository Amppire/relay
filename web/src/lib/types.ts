export interface User {
  id: string
  email: string
  name: string
  status: string
  created_at: string
  updated_at: string
}

export interface AuthResponse {
  user: User
  csrf_token: string
}

export interface MeResponse {
  user: User
  workspace_id: string
  csrf_token: string
  expires_at: string
}

export interface LinkItem {
  link_id: string
  resource_id: string
  slug: string
  hostname?: string
  url?: string
  type: 'redirect' | 'paste' | 'secret' | 'file' | 'request'
  destination_url?: string
  enabled: boolean
  access_count: number
  max_accesses?: number | null
  expires_at?: string | null
  created_at: string
}

export interface CreateLinkRequest {
  destination_url: string
  slug?: string
  redirect_code?: number
  policy_id?: string
  expires_at?: string
  max_accesses?: number
  preserve_query?: boolean
}

export interface CreateLinkResponse {
  link_id: string
  resource_id: string
  slug: string
  url: string
  destination_url: string
  expires_at?: string
  created_at: string
}

export interface UpdateLinkRequest {
  destination_url?: string
  enabled?: boolean
  expires_at?: string
  clear_expires_at?: boolean
  max_accesses?: number
  clear_max_accesses?: boolean
}

export interface CountBucket {
  key: string
  count: number
}

export interface AnalyticsEvent {
  id: string
  link_id: string
  resource_id: string
  timestamp: string
  ip: string
  user_agent: string
  referer: string
  country?: string
  device?: string
  browser?: string
  response_time_ms: number
}

export interface LinkStats {
  link_id: string
  total_clicks: number
  top_referers: CountBucket[]
  by_device: CountBucket[]
  by_browser: CountBucket[]
  recent_events: AnalyticsEvent[]
}

export interface CreatePasteRequest {
  content: string
  format: 'plaintext' | 'markdown' | 'code'
  language?: string
  title?: string
  slug?: string
  expires_at?: string
  max_accesses?: number
  line_numbers?: boolean
  raw_enabled?: boolean
}

export interface CreatePasteResponse {
  link_id: string
  resource_id: string
  slug: string
  url: string
  raw_url: string
  format: string
  language?: string
  expires_at?: string
  created_at: string
}

export interface CreateSecretRequest {
  ciphertext: string
  nonce: string
  cipher?: string
  cipher_version?: number
  destroy_after_read: boolean
  title?: string
  slug?: string
  expires_at?: string
}

export interface CreateSecretResponse {
  link_id: string
  resource_id: string
  slug: string
  url: string
  expires_at?: string
  created_at: string
}

export interface SecretPayloadResponse {
  resource_id: string
  ciphertext: string
  nonce: string
  cipher: string
  cipher_version: number
}

export interface PolicyRule {
  allow: {
    authenticated?: boolean
    mfa?: boolean
    email_domains?: string[]
    emails?: string[]
    allowed_cidrs?: string[]
    max_accesses?: number
  }
}

export interface Policy {
  id: string
  workspace_id: string
  name: string
  description?: string
  version: number
  rules: PolicyRule
  created_at: string
  updated_at: string
}

export interface APIKey {
  id: string
  workspace_id: string
  name: string
  key_prefix: string
  scopes: string[]
  expires_at?: string | null
  last_used_at?: string | null
  created_at: string
  revoked_at?: string | null
}

export interface CreateAPIKeyResponse {
  id: string
  name: string
  token: string
  key_prefix: string
  scopes: string[]
  expires_at?: string
  created_at: string
}

export interface Webhook {
  id: string
  workspace_id: string
  url: string
  events: string[]
  active: boolean
  created_at: string
}

export interface AuditEvent {
  id: string
  workspace_id: string
  actor_id?: string
  actor_type: string
  actor_name?: string
  actor_email?: string
  action: string
  resource_id?: string
  ip?: string
  user_agent?: string
  metadata?: Record<string, unknown>
  created_at: string
}

export interface UploadFileResponse {
  link_id: string
  slug: string
  url: string
  filename: string
}

export interface CreateRequestPortalRequest {
  public_key: string
  title?: string
  slug?: string
  expires_at?: string
}

export interface RequestPortalInfo {
  resource_id: string
  public_key: string
  fulfilled: boolean
  submitted_at?: string
  encrypted_payload?: string
  encrypted_key?: string
  nonce?: string
}

export type WorkspaceRole = 'owner' | 'admin' | 'editor' | 'viewer' | 'auditor'

export interface WorkspaceMember {
  id: string
  workspace_id: string
  user_id: string
  email: string
  name: string
  role: WorkspaceRole
  created_at: string
}

export interface CustomDomain {
  id: string
  workspace_id: string
  hostname: string
  is_default: boolean
  created_at: string
}
