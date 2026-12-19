export interface CreationOptionsJSON {
  challenge: string
  rp?: { id?: string; name?: string }
  user: { id: string; name: string; displayName: string }
  pubKeyCredParams?: Array<{ type: string; alg: number }>
  timeout?: number
  excludeCredentials?: Array<{ id: string; type?: string; transports?: string[] }>
  authenticatorSelection?: Record<string, unknown>
  attestation?: string
  extensions?: Record<string, unknown>
  hints?: string[]
}

export function isWebAuthnSupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    typeof navigator !== 'undefined' &&
    typeof navigator.credentials !== 'undefined'
  )
}

export function base64UrlToBuffer(value: string): ArrayBuffer {
  const padding = '='.repeat((4 - (value.length % 4)) % 4)
  const base64 = (value + padding).replace(/-/g, '+').replace(/_/g, '/')
  const raw = atob(base64)
  const bytes = new Uint8Array(raw.length)
  for (let i = 0; i < raw.length; i += 1) {
    bytes[i] = raw.charCodeAt(i)
  }
  return bytes.buffer as ArrayBuffer
}

export function bufferToBase64Url(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer)
  let binary = ''
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i] as number)
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export function toCreationOptions(json: CreationOptionsJSON): PublicKeyCredentialCreationOptions {
  const { challenge, user, excludeCredentials, ...rest } = json
  const options: Record<string, unknown> = {
    ...rest,
    challenge: base64UrlToBuffer(challenge),
    user: {
      id: base64UrlToBuffer(user.id),
      name: user.name,
      displayName: user.displayName,
    },
  }
  if (excludeCredentials) {
    options.excludeCredentials = excludeCredentials.map((item) => ({
      type: item.type ?? 'public-key',
      id: base64UrlToBuffer(item.id),
      ...(item.transports ? { transports: item.transports } : {}),
    }))
  }
  return options as unknown as PublicKeyCredentialCreationOptions
}

export function serializeRegistrationCredential(credential: PublicKeyCredential): string {
  const response = credential.response as AuthenticatorAttestationResponse
  const payload: Record<string, unknown> = {
    id: credential.id,
    rawId: bufferToBase64Url(credential.rawId),
    type: credential.type,
    clientExtensionResults: credential.getClientExtensionResults(),
    response: {
      clientDataJSON: bufferToBase64Url(response.clientDataJSON),
      attestationObject: bufferToBase64Url(response.attestationObject),
      transports: typeof response.getTransports === 'function' ? response.getTransports() : undefined,
    },
  }
  if (credential.authenticatorAttachment) {
    payload.authenticatorAttachment = credential.authenticatorAttachment
  }
  return JSON.stringify(payload)
}

export function describeWebAuthnError(error: unknown): string {
  const err = error as { name?: string; message?: string } | null
  if (!err) {
    return '通行密钥操作失败，请重试。'
  }
  switch (err.name) {
    case 'NotAllowedError':
    case 'AbortError':
      return '操作已取消或超时，请重试。'
    case 'InvalidStateError':
      return '该设备上已经存在此通行密钥，或通行密钥已失效。'
    case 'NotSupportedError':
      return '当前设备或浏览器不支持所需的通行密钥类型。'
    case 'SecurityError':
      return (
        '当前页面的来源（Origin）与服务器返回的 RP ID 不匹配，或页面未使用 HTTPS 安全上下文。' +
        '请检查站点「外部访问地址」/ 插件设置中的 RP ID 是否与当前访问域名一致。' +
        (err.message ? `（${err.message}）` : '')
      )
    default:
      return err.message || '通行密钥操作失败，请重试。'
  }
}
