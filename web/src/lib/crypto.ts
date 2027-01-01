// Client-side AES-256-GCM encryption using WebCrypto.
// Plaintext and DEKs never leave the browser.

function toBase64(bytes: Uint8Array): string {
  let binary = ''
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i])
  }
  return btoa(binary)
}

function toBase64URL(bytes: Uint8Array): string {
  return toBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function fromBase64(b64: string): Uint8Array {
  const normalized = b64.replace(/-/g, '+').replace(/_/g, '/')
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4)
  const binary = atob(padded)
  const out = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i)
  }
  return out
}

export interface EncryptedSecret {
  ciphertext: string // standard base64
  nonce: string // standard base64 (12 bytes)
  fragmentKey: string // base64url (32 bytes, appended to URL #fragment)
}

export async function encryptSecret(plaintext: string): Promise<EncryptedSecret> {
  const rawKey = crypto.getRandomValues(new Uint8Array(32))
  const nonce = crypto.getRandomValues(new Uint8Array(12))

  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    rawKey,
    { name: 'AES-GCM' },
    false,
    ['encrypt'],
  )

  const encoded = new TextEncoder().encode(plaintext)
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: nonce },
    cryptoKey,
    encoded,
  )

  return {
    ciphertext: toBase64(new Uint8Array(encrypted)),
    nonce: toBase64(nonce),
    fragmentKey: toBase64URL(rawKey),
  }
}

export async function decryptSecret(
  ciphertextB64: string,
  nonceB64: string,
  fragmentKeyB64Url: string,
): Promise<string> {
  const rawKey = fromBase64(fragmentKeyB64Url)
  const nonce = fromBase64(nonceB64)
  const ciphertext = fromBase64(ciphertextB64)

  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    rawKey.buffer as ArrayBuffer,
    { name: 'AES-GCM' },
    false,
    ['decrypt'],
  )

  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: nonce.buffer as ArrayBuffer },
    cryptoKey,
    ciphertext.buffer as ArrayBuffer,
  )

  return new TextDecoder().decode(decrypted)
}
