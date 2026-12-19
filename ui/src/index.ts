import { definePlugin } from '@halo-dev/ui-shared'
import { markRaw } from 'vue'
import PasskeySettings from './views/PasskeySettings.vue'

const isChinese = typeof navigator !== 'undefined' && navigator.language.toLowerCase().startsWith('zh')

export default definePlugin({
  components: {},
  routes: [],
  extensionPoints: {
    'uc:user:profile:tabs:create': () => [
      {
        id: 'passkey',
        label: isChinese ? '通行密钥' : 'Passkeys',
        component: markRaw(PasskeySettings),
        priority: 60,
      },
    ],
  },
})
