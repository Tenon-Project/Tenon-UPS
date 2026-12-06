import { flushPromises, mount } from '@vue/test-utils'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import { describe, expect, it, vi } from 'vitest'
import { createI18n } from 'vue-i18n'
import UpsHealthPanel from '../../frontend/UpsHealthPanel.vue'
import chinese from '../../frontend/i18n/zh-CN.json'

function setup(canOperate = true, canControl = true) {
  const http = {
    get: vi.fn(async (url: string) => ({ data: url.endsWith('/health') ? { score: 95, grade: 'A', reasons: [] } : url.endsWith('/test-schedule') ? { enabled: false, version: 0, test_type: 'quick', interval_days: 30, preferred_hour: 3, min_battery_charge: 90, max_ups_load: 80 } : { items: [] } })),
    post: vi.fn(async () => ({ data: {} })), put: vi.fn(async () => ({ data: {} })), delete: vi.fn(async () => ({ data: {} })),
  }
  const wrapper = mount(UpsHealthPanel, {
    props: { apiBase: '/plugin', upsId: 'ups-one', canOperate, canControl },
    global: { plugins: [createVuetify({ components, directives }), createI18n({ legacy: true, locale: 'zh-CN', messages: { 'zh-CN': chinese } })], provide: { httpClient: http } },
    attachTo: document.body,
  })
  return { wrapper, http }
}

describe('UPS health controls', () => {
  it('lets a reader inspect records without write controls', async () => {
    const { wrapper, http } = setup(false, false)
    await flushPromises()
    expect(wrapper.text()).toContain('95 / 100')
    await wrapper.findAll('button').find(button => button.text().includes('电池档案'))!.trigger('click')
    await flushPromises()
    expect(wrapper.text()).toContain('暂无电池档案')
    expect(wrapper.findAll('form')).toHaveLength(0)
    expect(http.post).not.toHaveBeenCalled()
    wrapper.unmount()
  })

  it('submits a battery record through a labeled form', async () => {
    const { wrapper, http } = setup()
    await flushPromises()
    await wrapper.findAll('button').find(button => button.text().includes('电池档案'))!.trigger('click')
    await flushPromises()
    await wrapper.get('input[name="battery_model"]').setValue('RBC-10')
    await wrapper.get('form[aria-label="电池档案"]').trigger('submit')
    await flushPromises()
    expect(http.post).toHaveBeenCalledWith('/plugin/devices/ups-one/batteries', expect.objectContaining({ battery_model: 'RBC-10', expected_lifespan_months: 36 }))
    expect(wrapper.get('[role="status"]').text()).toBe('操作成功')
    wrapper.unmount()
  })

  it('keeps the test action blocked when safety checks fail', async () => {
    const { wrapper, http } = setup()
    await flushPromises()
    await wrapper.findAll('button').find(button => button.text().includes('设备自检'))!.trigger('click')
    await flushPromises()
    http.get.mockImplementation(async (url: string) => ({ data: { allowed: false, checks: [{ check: 'redundancy', ok: false }] } }))
    await wrapper.findAll('button').find(button => button.text().includes('安全预检'))!.trigger('click')
    await flushPromises()
    expect(wrapper.text()).toContain('供电冗余 · 未通过')
    expect(wrapper.findAll('button').find(button => button.text().includes('开始测试'))!.attributes('disabled')).toBeDefined()
    expect(http.post).not.toHaveBeenCalled()
    wrapper.unmount()
  })
})
