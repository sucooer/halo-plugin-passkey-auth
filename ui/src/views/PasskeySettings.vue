<script lang="ts" setup>
import { onMounted, ref } from 'vue'
import { VAlert, VButton, VCard, VEmpty, VLoading, Toast } from '@halo-dev/components'
import {
  createPasskey,
  deletePasskey,
  extractErrorMessage,
  fetchRegistrationOptions,
  listPasskeys,
  renamePasskey,
  type PasskeyView,
} from '@/api/passkey'
import {
  describeWebAuthnError,
  isWebAuthnSupported,
  serializeRegistrationCredential,
  toCreationOptions,
} from '@/utils/webauthn'

const supported = ref(true)
const loading = ref(true)
const loadError = ref('')
const passkeys = ref<PasskeyView[]>([])
const newLabel = ref('')
const adding = ref(false)
const editingName = ref<string | null>(null)
const editingLabel = ref('')
const saving = ref(false)
const deletingName = ref<string | null>(null)

function formatTime(value: string | null): string {
  if (!value) {
    return ''
  }
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) {
    return value
  }
  return date.toLocaleString()
}

function transportText(transports: string[]): string {
  const labels: Record<string, string> = {
    internal: '设备内置',
    hybrid: '手机或平板',
    usb: 'USB 安全密钥',
    nfc: 'NFC 安全密钥',
    ble: '蓝牙安全密钥',
  }
  return transports.map((item) => labels[item] || item).join('、')
}

async function refresh() {
  loading.value = true
  loadError.value = ''
  try {
    passkeys.value = await listPasskeys()
  } catch (error) {
    loadError.value = extractErrorMessage(error, '加载通行密钥列表失败，请稍后重试。')
  } finally {
    loading.value = false
  }
}

async function handleAdd() {
  if (adding.value) {
    return
  }
  if (!supported.value) {
    return
  }
  adding.value = true
  try {
    const optionsJson = await fetchRegistrationOptions()
    const credential = await navigator.credentials.create({
      publicKey: toCreationOptions(optionsJson),
    })
    if (!credential) {
      Toast.error('未创建通行密钥，请重试。')
      return
    }
    const label = newLabel.value.trim() || '通行密钥'
    await createPasskey(label, serializeRegistrationCredential(credential as PublicKeyCredential))
    newLabel.value = ''
    Toast.success('通行密钥添加成功')
    await refresh()
  } catch (error) {
    const message = extractErrorMessage(error, '')
    Toast.error(message || describeWebAuthnError(error))
  } finally {
    adding.value = false
  }
}

function startRename(item: PasskeyView) {
  editingName.value = item.name
  editingLabel.value = item.label || ''
}

function cancelRename() {
  editingName.value = null
  editingLabel.value = ''
}

async function saveRename(item: PasskeyView) {
  const label = editingLabel.value.trim()
  if (!label) {
    Toast.warning('请输入通行密钥名称')
    return
  }
  if (label.length > 64) {
    Toast.warning('名称不能超过 64 个字符')
    return
  }
  saving.value = true
  try {
    await renamePasskey(item.name, label)
    Toast.success('名称已更新')
    cancelRename()
    await refresh()
  } catch (error) {
    Toast.error(extractErrorMessage(error, '重命名失败，请稍后重试。'))
  } finally {
    saving.value = false
  }
}

async function handleDelete(item: PasskeyView) {
  if (deletingName.value) {
    return
  }
  const name = item.label || '通行密钥'
  if (!window.confirm(`确定要删除通行密钥“${name}”吗？删除后将无法再使用它登录。`)) {
    return
  }
  deletingName.value = item.name
  try {
    await deletePasskey(item.name)
    Toast.success('通行密钥已删除')
    if (editingName.value === item.name) {
      cancelRename()
    }
    await refresh()
  } catch (error) {
    Toast.error(extractErrorMessage(error, '删除失败，请稍后重试。'))
  } finally {
    deletingName.value = null
  }
}

onMounted(() => {
  supported.value = isWebAuthnSupported()
  refresh()
})
</script>

<template>
  <VCard title="通行密钥">
    <div class="passkey-tab">
      <p class="passkey-tab__desc">
        使用指纹、面容、Windows Hello 或设备 PIN 登录 Halo，无需输入密码。通行密钥的私钥仅保存在您的设备或密码管理器中，Halo
        只保存公钥。绑定后，可在登录页选择“通行密钥”方式登录。
      </p>

      <VAlert
        v-if="!supported"
        type="warning"
        title="当前浏览器不支持通行密钥"
        description="请使用支持 WebAuthn 的现代浏览器，并通过 HTTPS 访问站点（localhost 除外）。"
      />

      <VAlert v-if="loadError" type="error" :title="loadError" />

      <div v-if="supported" class="passkey-tab__toolbar">
        <input
          v-model="newLabel"
          class="passkey-input"
          type="text"
          maxlength="64"
          placeholder="为新的通行密钥起个名字（可选，例如：我的笔记本）"
          :disabled="adding"
          @keyup.enter="handleAdd"
        />
        <VButton color="primary" :loading="adding" @click="handleAdd">添加通行密钥</VButton>
      </div>

      <VLoading v-if="loading" />

      <VEmpty
        v-else-if="passkeys.length === 0"
        title="还没有通行密钥"
        message="添加一个通行密钥后，就可以在登录页使用指纹、面容或设备 PIN 快速登录。"
      />

      <ul v-else class="passkey-list">
        <li v-for="item in passkeys" :key="item.name" class="passkey-item">
          <div class="passkey-item__main">
            <template v-if="editingName === item.name">
              <div class="passkey-item__rename">
                <input
                  v-model="editingLabel"
                  class="passkey-input"
                  type="text"
                  maxlength="64"
                  :disabled="saving"
                  @keyup.enter="saveRename(item)"
                />
                <VButton size="sm" color="primary" :loading="saving" @click="saveRename(item)">保存</VButton>
                <VButton size="sm" :disabled="saving" @click="cancelRename">取消</VButton>
              </div>
            </template>
            <template v-else>
              <div class="passkey-item__title">
                <span>{{ item.label || '通行密钥' }}</span>
                <span v-if="item.backedUp" class="passkey-badge">已同步</span>
                <span v-else-if="item.backupEligible" class="passkey-badge passkey-badge--plain">可同步</span>
              </div>
              <div class="passkey-item__meta">
                创建于 {{ formatTime(item.createdAt) }}
                <template v-if="item.lastUsedAt"> · 最近使用 {{ formatTime(item.lastUsedAt) }}</template>
                <template v-else> · 尚未使用</template>
                <template v-if="item.transports && item.transports.length">
                  · {{ transportText(item.transports) }}
                </template>
              </div>
            </template>
          </div>
          <div v-if="editingName !== item.name" class="passkey-item__actions">
            <VButton size="sm" variant="ghost" @click="startRename(item)">重命名</VButton>
            <VButton
              size="sm"
              variant="ghost"
              color="danger"
              :loading="deletingName === item.name"
              @click="handleDelete(item)"
            >
              删除
            </VButton>
          </div>
        </li>
      </ul>
    </div>
  </VCard>
</template>

<style scoped>
.passkey-tab {
  display: flex;
  flex-direction: column;
  gap: 1rem;
}

.passkey-tab__desc {
  margin: 0;
  font-size: 0.875rem;
  line-height: 1.6;
  opacity: 0.75;
}

.passkey-tab__toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.65rem;
}

.passkey-input {
  min-width: 16rem;
  flex: 1 1 16rem;
  height: 2.25rem;
  padding: 0 0.7rem;
  border: 1px solid var(--color-border, rgba(128, 128, 128, 0.35));
  border-radius: var(--rounded-base, 6px);
  background: var(--color-surface, transparent);
  color: inherit;
  font-size: 0.875rem;
  outline: none;
  transition: border-color 0.15s ease;
}

.passkey-input:focus {
  border-color: var(--color-primary, #4f46e5);
}

.passkey-list {
  margin: 0;
  padding: 0;
  list-style: none;
  border: 1px solid var(--color-border, rgba(128, 128, 128, 0.2));
  border-radius: var(--rounded-base, 6px);
  overflow: hidden;
}

.passkey-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 1rem;
  padding: 0.85rem 1rem;
}

.passkey-item + .passkey-item {
  border-top: 1px solid var(--color-border, rgba(128, 128, 128, 0.2));
}

.passkey-item__main {
  min-width: 0;
  flex: 1;
}

.passkey-item__title {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  font-size: 0.9rem;
  font-weight: 600;
}

.passkey-item__meta {
  margin-top: 0.25rem;
  font-size: 0.78rem;
  opacity: 0.65;
}

.passkey-item__rename {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.5rem;
}

.passkey-item__actions {
  display: flex;
  flex-shrink: 0;
  align-items: center;
  gap: 0.25rem;
}

.passkey-badge {
  display: inline-flex;
  align-items: center;
  padding: 0.05rem 0.45rem;
  border-radius: 999px;
  background: rgba(16, 185, 129, 0.15);
  color: #059669;
  font-size: 0.7rem;
  font-weight: 500;
}

.passkey-badge--plain {
  background: rgba(128, 128, 128, 0.15);
  color: inherit;
  opacity: 0.8;
}
</style>
