import { axiosInstance } from '@halo-dev/api-client'
import type { AxiosRequestConfig } from 'axios'
import type { CreationOptionsJSON } from '@/utils/webauthn'

export const API_BASE = '/apis/api.passkey.halo.run/v1alpha1'

/** Suppress Halo's generic error toast; this module reports precise errors itself. */
const MUTE = { mute: true } as unknown as AxiosRequestConfig

export interface PasskeyView {
  name: string
  label: string
  createdAt: string | null
  lastUsedAt: string | null
  backupEligible: boolean | null
  backedUp: boolean | null
  aaguid: string | null
  transports: string[]
  rpId: string | null
}

export async function fetchRegistrationOptions(): Promise<CreationOptionsJSON> {
  const { data } = await axiosInstance.post<{ publicKey: CreationOptionsJSON }>(
    `${API_BASE}/registration-options`,
    undefined,
    { ...MUTE },
  )
  return data.publicKey ?? (data as unknown as CreationOptionsJSON)
}

export async function createPasskey(label: string, credentialJson: string): Promise<PasskeyView> {
  const { data } = await axiosInstance.post<PasskeyView>(`${API_BASE}/passkeys`, credentialJson, {
    ...MUTE,
    params: { label },
    headers: { 'Content-Type': 'application/json' },
    transformRequest: [(value) => value],
  })
  return data
}

export async function listPasskeys(): Promise<PasskeyView[]> {
  const { data } = await axiosInstance.get<{ items?: PasskeyView[] }>(`${API_BASE}/passkeys`, {
    ...MUTE,
  })
  return Array.isArray(data?.items) ? data.items : []
}

export async function renamePasskey(name: string, label: string): Promise<PasskeyView> {
  const { data } = await axiosInstance.patch<PasskeyView>(
    `${API_BASE}/passkeys/${encodeURIComponent(name)}`,
    null,
    { ...MUTE, params: { label } },
  )
  return data
}

export async function deletePasskey(name: string): Promise<void> {
  await axiosInstance.delete(`${API_BASE}/passkeys/${encodeURIComponent(name)}`, {
    ...MUTE,
  })
}

export function extractErrorMessage(error: unknown, fallback: string): string {
  const err = error as {
    response?: {
      status?: number
      data?: { type?: string; message?: string; detail?: string; title?: string }
    }
    message?: string
  } | null
  const data = err?.response?.data
  if (err?.response?.status === 403 && data?.type === 'https://halo.run/probs/sudo-required') {
    return '该操作需要完成安全确认（sudo），已取消或验证未通过，请重试。'
  }
  return data?.message || data?.detail || data?.title || err?.message || fallback
}
