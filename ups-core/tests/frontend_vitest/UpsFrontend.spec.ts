import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'

import { flushPromises, mount } from '@vue/test-utils'
import { describe, expect, it, vi } from 'vitest'

vi.mock('@tenon/plugin-ui', () => ({
  StateIllustration: { name: 'StateIllustration', props: ['name', 'width'], template: '<img class="state-illustration-stub" :data-illustration="name" alt="" />' },
  PluginChart: {
    name: 'PluginChart',
    props: ['option', 'loading', 'empty', 'emptyText', 'height'],
    template: '<div class="plugin-chart-stub" />',
  },
  PluginStateView: {
    name: 'PluginStateView',
    props: ['state', 'title', 'description', 'retryText', 'skeletonVariant', 'skeletonRows', 'columns'],
    emits: ['retry'],
    template: `
      <div class="plugin-state-view-stub" :data-state="state">
        <div v-if="state === 'loading'" class="plugin-state-view-stub__loading" role="status" />
        <div v-else-if="state === 'error'" class="plugin-state-view-stub__error">
          <slot name="error"><span>{{ title }}</span><span>{{ description }}</span></slot>
        </div>
        <div v-else-if="state === 'empty'" class="plugin-state-view-stub__empty">
          <slot name="empty"><span>{{ title }}</span><span>{{ description }}</span></slot>
        </div>
        <slot v-else />
      </div>
    `,
  },
  // 趋势图直接复用宿主构造器；这里用轻量实现，断言插件只传数据与展示意图，
  // 不重复实现 grid / legend / 主题配色。
  buildLineOption: (input: Record<string, any>) => ({ __builder: 'buildLineOption', ...input }),
}))

// @ts-ignore - plugin SFC lives outside the web_develop TypeScript root.
import UpsDashboardWidget from '../../frontend/UpsDashboardWidget.vue'
// @ts-ignore - plugin SFC lives outside the web_develop TypeScript root.
import UpsPage from '../../frontend/UpsPage.vue'

const stubs = {
  UpsHealthPanel: { template: '<section class="ups-health-panel-stub" />' },
  PluginChart: { template: '<div class="plugin-chart-stub" />' },
  VAlert: { template: '<aside><slot /></aside>' },
  VBtn: {
    props: ['disabled', 'loading'],
    emits: ['click'],
    template: '<button type="button" :disabled="disabled || loading" @click="$emit(\'click\', $event)"><slot /></button>',
  },
  VBtnToggle: { template: '<div class="v-btn-toggle-stub"><slot /></div>' },
  VCard: { template: '<section><slot /></section>' },
  VCardActions: { template: '<footer><slot /></footer>' },
  VCardText: { template: '<main><slot /></main>' },
  VCardTitle: { template: '<h3><slot /></h3>' },
  VChip: {
    emits: ['click', 'click:close'],
    template: '<span class="v-chip" @click="$emit(\'click\', $event)"><slot /></span>',
  },
  VCol: { template: '<div><slot /></div>' },
  VDialog: {
    props: ['modelValue'],
    template: '<div v-if="modelValue"><slot /></div>',
  },
  VDivider: { template: '<hr />' },
  VForm: { template: '<form><slot /></form>' },
  VIcon: { template: '<i />' },
  VList: { template: '<ul><slot /></ul>' },
  VListItem: { template: '<li><slot /><slot name="append" /></li>' },
  VListItemSubtitle: { template: '<div><slot /></div>' },
  VListItemTitle: { template: '<div><slot /></div>' },
  VNavigationDrawer: {
    props: ['modelValue'],
    template: '<aside v-if="modelValue" class="ups-drawer-stub"><slot /></aside>',
  },
  VRow: { template: '<div><slot /></div>' },
  VCombobox: {
    props: ['modelValue', 'items', 'label', 'disabled'],
    emits: ['update:modelValue'],
    template: `<input :value="modelValue" :disabled="disabled" @input="$emit('update:modelValue', $event.target.value)" />`,
  },
  VSelect: {
    props: ['modelValue', 'items', 'label', 'disabled'],
    emits: ['update:modelValue'],
    template: '<select :disabled="disabled" />',
  },
  VSkeletonLoader: { template: '<div />' },
  VSnackbar: { template: '<div />' },
  VSpacer: { template: '<span />' },
  VSwitch: {
    props: ['modelValue', 'disabled', 'label'],
    emits: ['update:modelValue'],
    template:
      '<input type="checkbox" :checked="Boolean(modelValue)" :disabled="disabled" @change="$emit(\'update:modelValue\', $event.target.checked)" />',
  },
  VTable: { template: '<table><slot /></table>' },
  VTextField: {
    props: ['modelValue', 'label', 'disabled'],
    emits: ['update:modelValue'],
    template: '<input :value="modelValue" :disabled="disabled" @input="$emit(\'update:modelValue\', $event.target.value)" />',
  },
}

function makeHttpMock(overrides: Record<string, any> = {}) {
  const get = vi.fn(async (url: string) => {
    if (overrides.get) {
      const res = await overrides.get(url)
      if (res !== undefined) return res
    }
    if (url.endsWith('/devices')) {
      return { data: { items: [], total: 0, summary: { total: 0, onBatteryCount: 0, alertCount: 0, affectedNodeCount: 0 } } }
    }
    if (url.endsWith('/nodes')) {
      return { data: { items: [] } }
    }
    if (url.endsWith('/streams/status/ticket')) {
      return { data: { url: '' } }
    }
    if (url.endsWith('/topology')) {
      return { data: { ups_nodes: [], compute_nodes: [], comm_edges: [], power_feeds: [] } }
    }
    if (url.endsWith('/policies')) {
      return { data: { items: [] } }
    }
    if (url.endsWith('/protection-runs')) {
      return { data: { items: [] } }
    }
    return { data: {} }
  })
  return {
    get,
    post: overrides.post || vi.fn(async () => ({ data: {} })),
    put: overrides.put || vi.fn(async () => ({ data: {} })),
    patch: overrides.patch || vi.fn(async () => ({ data: {} })),
    delete: overrides.delete || vi.fn(async () => ({ data: {} })),
  }
}

describe('ups-core frontend components', () => {
  it('keeps alert acknowledgement and device writes unavailable to readers', async () => {
    const uid = '11111111-1111-1111-1111-111111111111'
    const event = { id: 'alert-one', title: 'UPS 告警', acknowledged: false, version: 1 }
    const httpClient = makeHttpMock({ get: async (url: string) => {
      if (url.endsWith('/devices')) return { data: { items: [{ id: uid, name: '只读 UPS' }], summary: {} } }
      if (url.endsWith(`/devices/${uid}`)) return { data: { id: uid, name: '只读 UPS', recentEvents: [event] } }
      if (url.endsWith('/trends')) return { data: { series: {} } }
    } })
    const wrapper = mount(UpsPage, { props: { apiBase: '/plugins-mock/ups-core' }, global: {
      mocks: { $t: (key: string) => key, $te: () => false },
      provide: { httpClient, pluginFrontendHost: { hasPermission: (permission: string) => permission.endsWith('.view') } }, stubs,
    } })
    await flushPromises()
    await wrapper.find('.ups-table-row').trigger('click')
    await flushPromises()
    expect(wrapper.text()).toContain('UPS 告警')
    expect(wrapper.findAll('button').some(button => ['确认', '添加 UPS', '编辑'].includes(button.text()))).toBe(false)
    await (wrapper.vm as any).ackEvent(event)
    expect(httpClient.post).not.toHaveBeenCalled()
    wrapper.unmount()
  })

  it('builds the 24h trend chart through the host builder so colors follow the theme', async () => {
    const upsId = '22222222-2222-2222-2222-222222222222'
    const httpClient = makeHttpMock({
      get: async (url: string) => {
        if (url.endsWith('/devices')) {
          return { data: { items: [{ id: upsId, name: '趋势 UPS', summaryStatus: 'online' }], summary: {} } }
        }
        if (url.endsWith(`/devices/${upsId}`)) {
          return { data: { id: upsId, name: '趋势 UPS', recentEvents: [] } }
        }
        if (url.endsWith('/trends')) {
          return {
            data: {
              series: {
                battery_charge_pct: [
                  { ts: 1766000000000, value: 100 },
                  { ts: 1766003600000, value: 98 },
                ],
                ups_load_pct: [
                  { ts: 1766000000000, value: 32 },
                  { ts: 1766003600000, value: 35 },
                ],
              },
            },
          }
        }
        return undefined
      },
    })

    const wrapper = mount(UpsPage, {
      props: { apiBase: '/plugins-mock/ups-core' },
      global: {
        mocks: { $t: (key: string) => key, $te: () => false },
        provide: { httpClient, pluginFrontendHost: { hasPermission: () => true } },
        stubs,
      },
    })
    await flushPromises()
    await wrapper.find('.ups-table-row').trigger('click')
    await flushPromises()

    const option = (wrapper.vm as any).trendChartOption

    // 走宿主共享构造器，而不是在插件里手写 legend / grid / 轴色。
    expect(option.__builder).toBe('buildLineOption')
    // 交给注册主题配色，插件不再自己判断深浅色，避免主题探测失效后文字看不清。
    expect(option.themeDriven).toBe(true)
    expect(option.xAxisType).toBe('time')
    expect(option.min).toBe(0)
    expect(option.max).toBe(100)
    expect(option.series.map((item: { label: string }) => item.label)).toEqual(['电量', '负载'])
    // 数据点必须是 [时间戳, 数值] 二元组，否则 time 轴会把下标当 1970 年渲染。
    expect(option.series[0].data).toEqual([
      [1766000000000, 100],
      [1766003600000, 98],
    ])
    expect(option.series[1].data).toEqual([
      [1766000000000, 32],
      [1766003600000, 35],
    ])

    wrapper.unmount()
  })

  it('follows host plugin frontend security constraints', () => {
    const files = ['UpsPage.vue', 'UpsDashboardWidget.vue', 'UpsTopologyView.vue', 'UpsPolicyView.vue']
    for (const file of files) {
      const source = readFileSync(resolve(process.cwd(), `../src/plugins/ups/ups-core/frontend/${file}`), 'utf8')
      expect(source, file).not.toMatch(/from\s+['"]axios['"]|import\s+axios/)
      expect(source, file).not.toMatch(/\bfetch\s*\(/)
      expect(source, file).not.toMatch(/new\s+WebSocket\s*\(/)
      expect(source, file).not.toContain('/api/')
      expect(source, file).not.toContain('/ws/')
      expect(source, file).not.toMatch(/\bsetInterval\s*\(/)
      expect(source, file).toMatch(/inject\s*:\s*(\[\s*['"]httpClient['"]|\{[\s\S]*httpClient)/)
      expect(source, file).not.toContain('v-tabs')
    }
    const pageSource = readFileSync(resolve(process.cwd(), '../src/plugins/ups/ups-core/frontend/UpsPage.vue'), 'utf8')
    expect(pageSource).toContain('payload?.event_type')
  })

  it('renders KPI summary, UPS table rows, right drawer, and dashboard widget', async () => {
    const sampleUps = {
      id: '11111111-1111-1111-1111-111111111111',
      name: '机柜主 UPS',
      mfr: 'APC',
      model: 'Smart-UPS 1500',
      vendorId: 'apc',
      summaryStatus: 'on_battery',
      rawStatus: 'OB DISCHRG',
      powerSource: 'battery',
      healthScore: 78,
      batteryCharge: 64,
      upsLoad: 48,
      batteryRuntimeSeconds: 1200,
      upsTemperature: 32.5,
      accessPoint: '主机直连 · usbhid-ups:auto',
      connectionState: 'connected',
      suppliedNodeCount: 2,
      version: 1,
    }

    const httpClient = makeHttpMock({
      get: async (url: string) => {
        if (url.endsWith('/devices')) {
          return {
            data: {
              items: [sampleUps],
              total: 1,
              summary: { total: 1, onBatteryCount: 1, alertCount: 1, affectedNodeCount: 2 },
            },
          }
        }
        if (url.endsWith(`/devices/${sampleUps.id}`)) {
          return {
            data: {
              ...sampleUps,
              connections: [{ id: 'c1', accessMode: 'host', driver: 'usbhid-ups', port: 'auto', hasSecret: false }],
              capability: { instcmds: ['beeper.mute', 'test.battery.start.quick'] },
              associatedNodes: [{ feedId: 'f1', nodeUuid: 'n1', nodeName: 'Node-01', nodeStatus: 'online', psuSlot: 'psu1', weight: 1 }],
              recentEvents: [],
            },
          }
        }
        if (url.endsWith(`/devices/${sampleUps.id}/trends`)) {
          return {
            data: {
              series: {
                battery_charge_pct: [{ ts: 1700000000000, value: 64 }],
                ups_load_pct: [{ ts: 1700000000000, value: 48 }],
              },
            },
          }
        }
        if (url.endsWith('/nodes')) {
          return { data: { items: [{ nodeUuid: 'n1', name: 'Node-01', status: 'online' }] } }
        }
        return undefined
      },
    })

    const wrapper = mount(UpsPage, {
      props: { apiBase: '/plugins-mock/ups-core' },
      global: {
        mocks: { $t: (k: string) => k, $te: () => false },
        provide: { httpClient, pluginFrontendHost: { hasPermission: () => true } },
        stubs,
      },
    })
    await flushPromises()
    expect(wrapper.text()).toContain('机柜主 UPS')
    expect(wrapper.text()).toContain('64%')

    // 点击行展开右侧平铺抽屉
    await wrapper.find('.ups-table-row').trigger('click')
    await flushPromises()
    expect(wrapper.find('.ups-drawer-stub').exists()).toBe(true)
    expect(wrapper.text()).toContain('beeper.mute')
    expect(wrapper.text()).toContain('Node-01')

    // 仪表盘小组件展示异常 UPS
    const widget = mount(UpsDashboardWidget, {
      props: { apiBase: '/plugins-mock/ups-core' },
      global: {
        mocks: { $t: (k: string) => k, $te: () => false },
        provide: { httpClient: { get: httpClient.get } },
        stubs,
      },
    })
    await flushPromises()
    expect(widget.text()).toContain('机柜主 UPS')
  })

  it('supports auto-discover dialog, permission gating, async SSE completion, and add-form prefill', async () => {
    const httpClient = makeHttpMock({
      get: async (url: string) => {
        if (url.endsWith('/nodes')) {
          return { data: { items: [{ nodeUuid: 'node-1', name: 'Node-01', status: 'online' }] } }
        }
        return undefined
      },
      post: vi.fn(async (url: string, body: Record<string, unknown>) => {
        if (url.endsWith('/discover')) {
          if (body.access_mode === 'node') {
            return {
              data: {
                items: [],
                total: 0,
                pending_request_ids: ['req-node-1'],
                errors: [],
              },
            }
          }
          return {
            data: {
              items: [
                {
                  port: '192.168.1.50',
                  driver: 'snmp-ups',
                  mfr: 'APC',
                  model: 'Smart-UPS 3000',
                  serial: 'SN-3000',
                  matched_vendor_id: 'apc',
                  matched_vendor_name: 'APC / 施耐德',
                },
              ],
              total: 1,
              pending_request_ids: [],
              errors: [],
            },
          }
        }
        return { data: {} }
      }),
    })

    // 1. 仅只读权限时隐藏“自动发现”按钮
    const readonlyWrapper = mount(UpsPage, {
      props: { apiBase: '/plugins-mock/ups-core' },
      global: {
        mocks: { $t: (k: string) => k, $te: () => false },
        provide: {
          httpClient,
          pluginFrontendHost: { hasPermission: (perm: string) => perm === 'plugin.ups-core.view' },
        },
        stubs,
      },
    })
    await flushPromises()
    expect(readonlyWrapper.find('.ups-discover-btn').exists()).toBe(false)

    // 2. 具备 operate 权限时展示按钮，打开弹窗扫描并填入添加表单
    const wrapper = mount(UpsPage, {
      props: { apiBase: '/plugins-mock/ups-core' },
      global: {
        mocks: { $t: (k: string) => k, $te: () => false },
        provide: {
          httpClient,
          pluginFrontendHost: { hasPermission: () => true },
        },
        stubs,
      },
    })
    await flushPromises()
    expect(wrapper.find('.ups-discover-btn').exists()).toBe(true)

    await wrapper.find('.ups-discover-btn').trigger('click')
    await flushPromises()
    expect(wrapper.find('.ups-discover-dialog').exists()).toBe(true)

    // 切换网络模式扫描并返回厂商摘要
    ;(wrapper.vm as any).discoverDialog.accessMode = 'network'
    ;(wrapper.vm as any).discoverDialog.scanTargetsText = '192.168.1.50'
    await wrapper.find('.ups-start-discover-btn').trigger('click')
    await flushPromises()

    expect(httpClient.post).toHaveBeenCalledWith(
      '/plugins-mock/ups-core/discover',
      expect.objectContaining({
        access_mode: 'network',
        scan_targets: ['192.168.1.50'],
      }),
    )
    expect(wrapper.text()).toContain('Smart-UPS 3000')
    expect(wrapper.text()).toContain('APC / 施耐德')

    // 点击“填入添加表单”关闭发现弹窗并预填添加 UPS 表单
    await wrapper.find('.ups-fill-discovered-btn').trigger('click')
    await flushPromises()
    expect(wrapper.find('.ups-discover-dialog').exists()).toBe(false)
    expect((wrapper.vm as any).formDialog.open).toBe(true)
    expect((wrapper.vm as any).formDialog.driver).toBe('snmp-ups')
    expect((wrapper.vm as any).formDialog.port).toBe('192.168.1.50')
    expect((wrapper.vm as any).formDialog.model).toBe('Smart-UPS 3000')
    expect((wrapper.vm as any).formDialog.mfr).toBe('APC')
    expect((wrapper.vm as any).formDialog.serial).toBe('SN-3000')
    expect((wrapper.vm as any).formDialog.accessMode).toBe('network')
    expect((wrapper.vm as any).formDialog.vendorId).toBe('apc')

    // 3. 节点异步发现 + SSE ups.discovery.completed 回流刷新结果
    await wrapper.find('.ups-discover-btn').trigger('click')
    ;(wrapper.vm as any).discoverDialog.accessMode = 'node'
    ;(wrapper.vm as any).discoverDialog.nodeUuid = 'node-1'
    await wrapper.find('.ups-start-discover-btn').trigger('click')
    await flushPromises()
    expect((wrapper.vm as any).discoverDialog.pendingRequestIds).toEqual(['req-node-1'])
    expect((wrapper.vm as any).discoverDialog.scanning).toBe(true)

    ;(wrapper.vm as any).handleStreamEvent({
      data: JSON.stringify({
        event_type: 'ups.discovery.completed',
        data: {
          request_id: 'req-node-1',
          status: 'completed',
          items: [
            {
              port: '/dev/usb/hiddev0',
              driver: 'usbhid-ups',
              mfr: 'APC',
              model: 'Back-UPS 650',
              serial: 'NODE-SN-1',
            },
          ],
        },
      }),
    })
    await flushPromises()
    expect((wrapper.vm as any).discoverDialog.pendingRequestIds).toEqual([])
    expect((wrapper.vm as any).discoverDialog.scanning).toBe(false)
    expect(wrapper.text()).toContain('Back-UPS 650')
  })

  it('switches to topology view, renders dashed comm & solid power edges, highlights insufficient redundancy, and edits feeds/requirements', async () => {
    const topologyPayload = {
      ups_nodes: [
        {
          id: 'ups-1',
          name: 'Rack-UPS-A',
          summary_status: 'online',
          access_mode: 'node',
          connection_node_uuid: 'node-a',
          battery_charge: 100,
          battery_runtime_seconds: 2400,
          health_score: 98,
        },
        {
          id: 'ups-2',
          name: 'Rack-UPS-B',
          summary_status: 'on_battery',
          access_mode: 'network',
          connection_node_uuid: '',
          battery_charge: 55,
          battery_runtime_seconds: 900,
          health_score: 75,
        },
      ],
      compute_nodes: [
        {
          node_uuid: 'node-a',
          name: 'Compute-01',
          min_supplies: 2,
          priority: 10,
          depends_on: ['node-b'],
          shutdown_seconds: 90,
          recovery_method: 'wol',
          available_supplies: 1,
          total_feeds: 1,
          redundancy_ok: false,
          version: 2,
        },
        {
          node_uuid: 'node-b',
          name: 'Storage-01',
          min_supplies: 1,
          priority: 20,
          depends_on: [],
          shutdown_seconds: 120,
          recovery_method: 'none',
          available_supplies: 1,
          total_feeds: 1,
          redundancy_ok: true,
          version: 1,
        },
      ],
      comm_edges: [
        {
          id: 'conn-1',
          ups_id: 'ups-1',
          access_mode: 'node',
          node_uuid: 'node-a',
          state: 'connected',
          driver: 'usbhid-ups',
          port: 'auto',
        },
      ],
      power_feeds: [
        {
          id: 'feed-1',
          ups_id: 'ups-1',
          node_uuid: 'node-a',
          outlet_id: null,
          psu_slot: 'psu1',
          weight: 1,
          enabled: true,
          notes: 'Primary PSU',
          available: true,
          version: 3,
        },
        {
          id: 'feed-2',
          ups_id: 'ups-2',
          node_uuid: 'node-b',
          outlet_id: null,
          psu_slot: 'psu2',
          weight: 1,
          enabled: true,
          notes: '',
          available: false,
          version: 1,
        },
      ],
    }

    const post = vi.fn(async () => ({ data: { id: 'feed-new' } }))
    const patch = vi.fn(async () => ({ data: { id: 'feed-1', version: 4 } }))
    const del = vi.fn(async () => ({ data: {} }))
    const put = vi.fn(async () => ({ data: { node_uuid: 'node-a', version: 3 } }))

    const httpClient = makeHttpMock({
      get: async (url: string) => {
        if (url.endsWith('/topology')) return { data: topologyPayload }
        if (url.endsWith('/nodes')) {
          return {
            data: {
              items: [
                { nodeUuid: 'node-a', name: 'Compute-01' },
                { nodeUuid: 'node-b', name: 'Storage-01' },
              ],
            },
          }
        }
        return undefined
      },
      post,
      patch,
      delete: del,
      put,
    })

    // 只读用户（无 plugin.ups-core.policy 权限）仅可查看拓扑，隐藏写操作控件
    const readonlyWrapper = mount(UpsPage, {
      props: { apiBase: '/plugins-mock/ups-core' },
      global: {
        mocks: { $t: (k: string) => k, $te: () => false },
        provide: {
          httpClient,
          pluginFrontendHost: { hasPermission: (perm: string) => perm === 'plugin.ups-core.view' },
        },
        stubs,
      },
    })
    await flushPromises()
    await readonlyWrapper.find('.ups-view-topology-btn').trigger('click')
    await flushPromises()
    expect(readonlyWrapper.find('.ups-topo-add-feed-btn').exists()).toBe(false)
    expect(readonlyWrapper.find('.ups-topo-port-out').exists()).toBe(false)
    expect(readonlyWrapper.find('.ups-topo-edit-req-btn').exists()).toBe(false)

    // 具备策略权限用户
    const wrapper = mount(UpsPage, {
      props: { apiBase: '/plugins-mock/ups-core' },
      global: {
        mocks: { $t: (k: string) => k, $te: () => false },
        provide: {
          httpClient,
          pluginFrontendHost: { hasPermission: () => true },
        },
        stubs,
      },
    })
    await flushPromises()
    await wrapper.find('.ups-view-topology-btn').trigger('click')
    await flushPromises()

    expect(httpClient.get).toHaveBeenCalledWith('/plugins-mock/ups-core/topology')

    // 通信虚线与供电实线检查
    const commPaths = wrapper.findAll('path.ups-comm-edge')
    expect(commPaths).toHaveLength(1)
    expect(commPaths[0].attributes('stroke-dasharray')).toBe('6 4')

    const powerPaths = wrapper.findAll('path.ups-power-edge')
    expect(powerPaths).toHaveLength(2)
    expect(powerPaths[0].attributes('stroke-dasharray')).toBeUndefined()
    expect(wrapper.text()).toContain('psu1')
    expect(wrapper.text()).toContain('psu2')

    // 冗余不足节点显式标红并展示 available_supplies / min_supplies
    const insufficientNode = wrapper.find('[data-node-uuid="node-a"]')
    expect(insufficientNode.classes()).toContain('ups-topo-compute-node--insufficient')
    expect(insufficientNode.text()).toContain('1 / 2')

    const okNode = wrapper.find('[data-node-uuid="node-b"]')
    expect(okNode.classes()).not.toContain('ups-topo-compute-node--insufficient')
    expect(okNode.text()).toContain('1 / 1')

    // 点击 UPS 端口 -> 点击目标节点新增 PowerFeed (POST power-feeds)
    const ports = wrapper.findAll('.ups-topo-port-out')
    await ports[1].trigger('click')
    await insufficientNode.trigger('click')
    await flushPromises()
    expect(wrapper.find('.ups-feed-dialog').exists()).toBe(true)
    const topoVm = wrapper.findComponent({ name: 'UpsTopologyView' }).vm as any
    topoVm.feedDialog.psuSlot = 'psu2'
    topoVm.feedDialog.weight = 1
    topoVm.feedDialog.notes = 'Redundant B'
    await wrapper.find('.ups-save-feed-btn').trigger('click')
    await flushPromises()

    expect(post).toHaveBeenCalledWith('/plugins-mock/ups-core/power-feeds', {
      ups_id: 'ups-2',
      node_uuid: 'node-a',
      psu_slot: 'psu2',
      weight: 1,
      enabled: true,
      notes: 'Redundant B',
    })

    // 点击已有供电连线编辑并删除 (PATCH / DELETE power-feeds/<id>)
    await wrapper.findAll('.ups-power-edge-group')[0].trigger('click')
    await flushPromises()
    topoVm.feedDialog.psuSlot = 'psu1-main'
    await wrapper.find('.ups-save-feed-btn').trigger('click')
    await flushPromises()
    expect(patch).toHaveBeenCalledWith('/plugins-mock/ups-core/power-feeds/feed-1', {
      version: 3,
      psu_slot: 'psu1-main',
      weight: 1,
      enabled: true,
      notes: 'Primary PSU',
    })

    await wrapper.findAll('.ups-power-edge-group')[0].trigger('click')
    await flushPromises()
    await wrapper.find('.ups-delete-feed-btn').trigger('click')
    await flushPromises()
    expect(del).toHaveBeenCalledWith('/plugins-mock/ups-core/power-feeds/feed-1', {
      data: { version: 3 },
    })

    // 编辑受管节点供电需求 (PUT node-requirements/<node_uuid>)
    await insufficientNode.find('.ups-topo-edit-req-btn').trigger('click')
    await flushPromises()
    expect(wrapper.find('.ups-req-dialog').exists()).toBe(true)
    topoVm.reqDialog.minSupplies = 2
    topoVm.reqDialog.priority = 5
    topoVm.reqDialog.shutdownSeconds = 60
    topoVm.reqDialog.dependsOn = ['node-b']
    await wrapper.find('.ups-save-req-btn').trigger('click')
    await flushPromises()

    expect(put).toHaveBeenCalledWith('/plugins-mock/ups-core/node-requirements/node-a', {
      min_supplies: 2,
      priority: 5,
      depends_on: ['node-b'],
      shutdown_seconds: 60,
      version: 2,
    })
  })

  it('switches to policy view, creates/toggles/deletes protection policies, and cancels protection runs', async () => {
    const samplePolicy = {
      id: 'pol-1',
      name: '市电中断分级保护',
      scope_kind: 'global',
      target_ups_ids: [],
      dry_run: true,
      cooldown_seconds: 300,
      enabled: true,
      version: 2,
      rules: [
        {
          id: 'rule-1',
          order_index: 0,
          trigger_kind: 'on_battery',
          trigger_params: {},
          action_kind: 'alert',
          action_params: {},
          delay_seconds: 0,
          priority: 10,
          depends_on_rule_ids: [],
          require_approval: false,
          enabled: true,
        },
        {
          id: 'rule-2',
          order_index: 1,
          trigger_kind: 'low_battery',
          trigger_params: { threshold: 20 },
          action_kind: 'shutdown_node',
          action_params: {},
          delay_seconds: 30,
          priority: 50,
          depends_on_rule_ids: ['rule-1'],
          require_approval: false,
          enabled: true,
        },
      ],
    }

    const sampleRun = {
      id: 'run-1',
      policy_id: 'pol-1',
      policy_name: '市电中断分级保护',
      ups_id: 'ups-1',
      ups_name: '主 UPS',
      trigger_reason: 'on_battery',
      state: 'running',
      started_at: '2026-12-02T09:30:00Z',
    }
    const rawStartedAt = sampleRun.started_at

    const post = vi.fn(async () => ({ data: { id: 'pol-2' } }))
    const patch = vi.fn(async () => ({ data: { ...samplePolicy, enabled: false, version: 3 } }))
    const del = vi.fn(async () => ({ data: {} }))

    const httpClient = makeHttpMock({
      get: async (url: string) => {
        if (url.endsWith('/devices')) {
          return {
            data: {
              items: [{ id: 'ups-1', name: '主 UPS', summaryStatus: 'online', healthScore: 100 }],
              total: 1,
              summary: { total: 1, onBatteryCount: 0, alertCount: 0, affectedNodeCount: 0 },
            },
          }
        }
        if (url.endsWith('/policies')) return { data: { items: [samplePolicy] } }
        if (url.endsWith('/protection-runs')) return { data: { items: [sampleRun] } }
        return undefined
      },
      post,
      patch,
      delete: del,
    })

    // 只读用户权限隔离
    const readonlyWrapper = mount(UpsPage, {
      props: { apiBase: '/plugins-mock/ups-core' },
      global: {
        mocks: { $t: (k: string) => k, $te: () => false },
        provide: {
          httpClient,
          pluginFrontendHost: { hasPermission: (perm: string) => perm === 'plugin.ups-core.view' },
        },
        stubs,
      },
    })
    await flushPromises()
    await readonlyWrapper.find('.ups-view-policy-btn').trigger('click')
    await flushPromises()
    expect(readonlyWrapper.find('.ups-create-policy-btn').exists()).toBe(false)
    expect(readonlyWrapper.find('.ups-cancel-run-btn').exists()).toBe(false)

    // 策略管理员用户
    const wrapper = mount(UpsPage, {
      props: { apiBase: '/plugins-mock/ups-core' },
      global: {
        mocks: { $t: (k: string) => k, $te: () => false },
        provide: {
          httpClient,
          pluginFrontendHost: { hasPermission: () => true },
        },
        stubs,
      },
    })
    await flushPromises()
    await wrapper.find('.ups-view-policy-btn').trigger('click')
    await flushPromises()

    expect(httpClient.get).toHaveBeenCalledWith('/plugins-mock/ups-core/policies')
    expect(httpClient.get).toHaveBeenCalledWith('/plugins-mock/ups-core/protection-runs')
    expect(wrapper.text()).toContain('市电中断分级保护')
    expect(wrapper.text()).toContain('电池供电 → 发送告警 (0s / P10)')
    expect(wrapper.text()).toContain('低电量 (20) → 关闭受管节点 (30s / P50)')
    expect(wrapper.text()).not.toContain(rawStartedAt)

    // 开关切换策略启用状态
    await wrapper.find('.ups-policy-toggle').setValue(false)
    await flushPromises()
    expect(patch).toHaveBeenCalledWith('/plugins-mock/ups-core/policies/pol-1', {
      version: 2,
      enabled: false,
    })

    // 新建策略（单个弹窗，无嵌套 tabs）
    await wrapper.find('.ups-create-policy-btn').trigger('click')
    await flushPromises()
    expect(wrapper.find('.ups-policy-dialog').exists()).toBe(true)

    const policyVm = wrapper.findComponent({ name: 'UpsPolicyView' }).vm as any
    policyVm.policyDialog.name = 'UPS 过载降载'
    policyVm.policyDialog.scopeKind = 'ups'
    policyVm.policyDialog.targetUpsIds = ['ups-1']
    policyVm.policyDialog.dryRun = false
    policyVm.policyDialog.cooldownSeconds = 600
    policyVm.policyDialog.rules[0].condition = 'overload'
    policyVm.policyDialog.rules[0].threshold = 85
    policyVm.policyDialog.rules[0].action_kind = 'stop_vms'
    policyVm.policyDialog.rules[0].delay_seconds = 15
    policyVm.policyDialog.rules[0].priority = 20

    await wrapper.find('.ups-add-rule-btn').trigger('click')
    await flushPromises()
    policyVm.policyDialog.rules[1].condition = 'runtime_below'
    policyVm.policyDialog.rules[1].threshold = 180
    policyVm.policyDialog.rules[1].action_kind = 'ups_shutdown_return'
    policyVm.policyDialog.rules[1].delay_seconds = 45
    policyVm.policyDialog.rules[1].priority = 90
    policyVm.policyDialog.rules[1].depends_on_rule_id = 'rule_0'

    await wrapper.find('.ups-save-policy-btn').trigger('click')
    await flushPromises()

    expect(post).toHaveBeenCalledWith('/plugins-mock/ups-core/policies', {
      name: 'UPS 过载降载',
      scope_kind: 'ups',
      target_ups_ids: ['ups-1'],
      dry_run: false,
      cooldown_seconds: 600,
      enabled: true,
      rules: [
        {
          id: 'rule_0',
          order_index: 0,
          trigger_kind: 'overload',
          trigger_params: { threshold: 85 },
          action_kind: 'stop_vms',
          action_params: {},
          delay_seconds: 15,
          priority: 20,
          depends_on_rule_ids: [],
          require_approval: false,
          enabled: true,
        },
        {
          id: 'rule_1',
          order_index: 1,
          trigger_kind: 'runtime_below',
          trigger_params: { threshold: 180 },
          action_kind: 'ups_shutdown_return',
          action_params: {},
          delay_seconds: 45,
          priority: 90,
          depends_on_rule_ids: ['rule_0'],
          require_approval: false,
          enabled: true,
        },
      ],
    })

    // 取消正在运行的保护执行记录
    await wrapper.find('.ups-cancel-run-btn').trigger('click')
    await flushPromises()
    expect(post).toHaveBeenCalledWith('/plugins-mock/ups-core/protection-runs/run-1/cancel', {})

    // 删除策略确认
    await wrapper.find('.ups-delete-policy-btn').trigger('click')
    await flushPromises()
    await policyVm.confirmDeletePolicy()
    await flushPromises()
    expect(del).toHaveBeenCalledWith('/plugins-mock/ups-core/policies/pol-1', {
      data: { version: 2 },
    })
  })
})
