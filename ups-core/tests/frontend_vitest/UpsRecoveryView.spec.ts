import { flushPromises, mount } from '@vue/test-utils'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import { createI18n } from 'vue-i18n'
import { describe, expect, it, vi } from 'vitest'
import UpsRecoveryView from '../../frontend/UpsRecoveryView.vue'
import chinese from '../../frontend/i18n/zh-CN.json'

function setup(canPolicy = true) {
  const data = { requirements: [{ node_uuid: 'node-one', recovery_method: 'ipmi', recovery_params: { bmc_host: '192.168.10.8', username: 'operator' }, has_credentials: true, min_supplies: 2, priority: 70, depends_on: ['storage-node'], shutdown_seconds: 120, version: 7 }], actions: [{ id: 'failed-action', node_uuid: 'node-one', state: 'failed', error_message: 'recovery_timeout', version: 3 }] }
  const http = { get: vi.fn(async () => ({ data })), put: vi.fn(async () => ({ data: {} })), post: vi.fn(async () => ({ data: {} })) }
  const wrapper = mount(UpsRecoveryView, { props: { apiBase: '/plugin', canPolicy, visibleNodes: [{ nodeUuid: 'node-one', name: '计算节点' }] }, global: { plugins: [createVuetify({ components, directives }), createI18n({ legacy: true, locale: 'zh-CN', messages: { 'zh-CN': chinese } })], provide: { httpClient: http } }, attachTo: document.body })
  return { wrapper, http }
}

describe('power restoration settings', () => {
  it('keeps credentials blank and preserves the node dependency settings', async () => {
    const { wrapper, http } = setup()
    await flushPromises()
    expect((wrapper.get('input[name="bmc_password"]').element as HTMLInputElement).value).toBe('')
    await wrapper.get('form').trigger('submit')
    await flushPromises()
    expect(http.put).toHaveBeenCalledWith('/plugin/node-requirements/node-one', expect.objectContaining({ min_supplies: 2, priority: 70, depends_on: ['storage-node'], version: 7, recovery_params: expect.objectContaining({ bmc_host: '192.168.10.8' }) }))
    expect(http.put.mock.calls[0][1]).not.toHaveProperty('recovery_password')
    wrapper.unmount()
  })

  it('does not expose write or credential controls to a reader', async () => {
    const { wrapper, http } = setup(false)
    await flushPromises()
    expect(wrapper.text()).toContain('节点未在规定时间内重新上线')
    expect(wrapper.find('input[type="password"]').exists()).toBe(false)
    expect(wrapper.findAll('button').some(button => button.text().includes('保存恢复策略') || button.text().includes('重试'))).toBe(false)
    expect(http.put).not.toHaveBeenCalled()
    expect(http.post).not.toHaveBeenCalled()
    wrapper.unmount()
  })
})
