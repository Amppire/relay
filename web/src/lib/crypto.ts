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

export interface EncryptedBinary {
  ciphertext: Uint8Array
  nonce: string // standard base64 (12 bytes)
  fragmentKey: string // base64url (32 bytes)
}

export async function encryptBytes(data: Uint8Array): Promise<EncryptedBinary> {
  const rawKey = crypto.getRandomValues(new Uint8Array(32))
  const nonce = crypto.getRandomValues(new Uint8Array(12))

  const cryptoKey = await crypto.subtle.importKey('raw', rawKey, { name: 'AES-GCM' }, false, ['encrypt'])
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: nonce },
    cryptoKey,
    data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer,
  )

  return {
    ciphertext: new Uint8Array(encrypted),
    nonce: toBase64(nonce),
    fragmentKey: toBase64URL(rawKey),
  }
}

export async function decryptBytes(
  ciphertext: Uint8Array,
  nonceB64: string,
  fragmentKeyB64Url: string,
): Promise<Uint8Array> {
  const rawKey = fromBase64(fragmentKeyB64Url)
  const nonce = fromBase64(nonceB64)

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
    ciphertext.buffer.slice(ciphertext.byteOffset, ciphertext.byteOffset + ciphertext.byteLength) as ArrayBuffer,
  )
  return new Uint8Array(decrypted)
}

// Asymmetric ECDH P-256 + AES-256-GCM for Request Portals
export interface RequestKeyPair {
  publicKeyB64: string // SPKI base64
  privateKeyB64: string // PKCS8 base64
}

export async function generateRequestKeyPair(): Promise<RequestKeyPair> {
  const pair = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveKey'],
  )
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey))
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey))
  return {
    publicKeyB64: toBase64(spki),
    privateKeyB64: toBase64(pkcs8),
  }
}

export async function encryptForRequestPortal(
  plaintext: string,
  recipientPublicKeyB64: string,
): Promise<{ payloadB64: string; ephemeralPubKeyB64: string; nonceB64: string }> {
  const recipientPubBytes = fromBase64(recipientPublicKeyB64)
  const recipientPub = await crypto.subtle.importKey(
    'spki',
    recipientPubBytes.buffer as ArrayBuffer,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  )

  const ephemeral = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveKey'],
  )

  const sharedAESKey = await crypto.subtle.deriveKey(
    { name: 'ECDH', public: recipientPub },
    ephemeral.privateKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  )

  const nonce = crypto.getRandomValues(new Uint8Array(12))
  const encoded = new TextEncoder().encode(plaintext)
  const encrypted = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, sharedAESKey, encoded)
  const ephPub = new Uint8Array(await crypto.subtle.exportKey('spki', ephemeral.publicKey))

  return {
    payloadB64: toBase64(new Uint8Array(encrypted)),
    ephemeralPubKeyB64: toBase64(ephPub),
    nonceB64: toBase64(nonce),
  }
}

export async function decryptFromRequestPortal(
  payloadB64: string,
  ephemeralPubKeyB64: string,
  nonceB64: string,
  privateKeyB64: string,
): Promise<string> {
  const privBytes = fromBase64(privateKeyB64)
  const privKey = await crypto.subtle.importKey(
    'pkcs8',
    privBytes.buffer as ArrayBuffer,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveKey'],
  )

  const ephBytes = fromBase64(ephemeralPubKeyB64)
  const ephPub = await crypto.subtle.importKey(
    'spki',
    ephBytes.buffer as ArrayBuffer,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  )

  const sharedAESKey = await crypto.subtle.deriveKey(
    { name: 'ECDH', public: ephPub },
    privKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt'],
  )

  const nonce = fromBase64(nonceB64)
  const payload = fromBase64(payloadB64)
  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: nonce.buffer as ArrayBuffer },
    sharedAESKey,
    payload.buffer as ArrayBuffer,
  )
  return new TextDecoder().decode(decrypted)
}
