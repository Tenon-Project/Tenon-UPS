<template>
  <section class="d-flex flex-column ga-3">
    <div class="d-flex align-center justify-space-between">
      <h3 class="text-subtitle-1">{{ t('title', '健康与维护') }}</h3>
      <v-btn type="button" variant="text" :loading="loading" @click="load">{{ t('refresh', '刷新') }}</v-btn>
    </div>
    <v-alert v-if="error" type="error" role="alert" density="compact">{{ error }}</v-alert>
    <p v-if="message" role="status" class="text-body-2">{{ message }}</p>
    <v-progress-linear v-if="loading" indeterminate :aria-label="t('loading', '加载健康数据')" />
    <template v-if="health">
      <p class="text-h5">{{ health.score }} / 100 <span class="text-body-2">{{ health.grade }}</span></p>
      <ul v-if="health.reasons?.length" class="pl-5 text-body-2">
        <li v-for="(reason, index) in health.reasons" :key="index">{{ reason.message || reason.reason || reason.code }}</li>
      </ul>
    </template>
    <v-expansion-panels variant="accordion">
      <v-expansion-panel :title="t('battery', '电池档案')">
        <v-expansion-panel-text>
          <ul v-if="batteries.length" class="pl-4 mb-3">
            <li v-for="item in batteries" :key="item.id" class="mb-2">
              {{ item.battery_model || '—' }} · {{ formatDateTime(item.installed_at, '—') }}
              <template v-if="canOperate">
                <v-btn type="button" variant="text" :disabled="busy" :aria-label="`${t('edit', '编辑')} ${item.battery_model}`" @click="battery = { ...item }">{{ t('edit', '编辑') }}</v-btn>
                <v-btn type="button" variant="text" color="error" :disabled="busy" :aria-label="`${t('remove', '删除')} ${item.battery_model}`" @click="remove('batteries', item)">{{ t('remove', '删除') }}</v-btn>
              </template>
            </li>
          </ul>
          <p v-else class="mb-3">{{ t('noBattery', '暂无电池档案') }}</p>
          <v-form v-if="canOperate" :aria-label="t('battery', '电池档案')" validate-on="submit" @submit.prevent="saveBattery">
            <v-text-field v-model="battery.battery_model" name="battery_model" :label="t('model', '电池型号')" maxlength="128" />
            <v-text-field v-model="battery.installed_at" name="installed_at" type="date" :label="t('installed', '安装日期')" />
            <v-text-field v-model.number="battery.expected_lifespan_months" name="lifespan" type="number" min="1" max="240" required :label="t('lifespan', '预期寿命（月）')" :rules="[v => (Number.isInteger(Number(v)) && Number(v) >= 1 && Number(v) <= 240) || t('invalid', '请检查输入值')]" />
            <v-textarea v-model="battery.notes" name="notes" :label="t('notes', '备注')" maxlength="2000" rows="2" />
            <v-btn type="submit" color="primary" :loading="busy" :disabled="busy">{{ t('saveBattery', '保存电池档案') }}</v-btn>
            <v-btn v-if="battery.id" type="button" variant="text" @click="resetBattery">{{ t('cancel', '取消') }}</v-btn>
          </v-form>
        </v-expansion-panel-text>
      </v-expansion-panel>
      <v-expansion-panel :title="t('maintenance', '维护事项')">
        <v-expansion-panel-text>
          <ul v-if="maintenance.length" class="pl-4 mb-3">
            <li v-for="item in maintenance" :key="item.id" class="mb-2">
              {{ item.title }} · {{ item.status }}
              <v-btn v-if="canOperate && item.status !== 'completed'" type="button" variant="text" :disabled="busy" :aria-label="`${t('complete', '完成')} ${item.title}`" @click="complete(item)">{{ t('complete', '完成') }}</v-btn>
              <v-btn v-if="canOperate" type="button" variant="text" color="error" :disabled="busy" :aria-label="`${t('remove', '删除')} ${item.title}`" @click="remove('maintenance', item)">{{ t('remove', '删除') }}</v-btn>
            </li>
          </ul>
          <p v-else class="mb-3">{{ t('noMaintenance', '暂无维护事项') }}</p>
          <v-form v-if="canOperate" :aria-label="t('maintenance', '维护事项')" validate-on="submit" @submit.prevent="saveMaintenance">
            <v-text-field v-model="maintenanceTitle" name="title" required maxlength="128" :label="t('itemTitle', '事项名称')" :rules="[v => Boolean(v?.trim()) || t('required', '请填写此项')]" />
            <v-btn type="submit" color="primary" :loading="busy" :disabled="busy">{{ t('addMaintenance', '添加维护事项') }}</v-btn>
          </v-form>
        </v-expansion-panel-text>
      </v-expansion-panel>
      <v-expansion-panel :title="t('tests', '设备自检')">
        <v-expansion-panel-text>
          <v-form v-if="canControl" :aria-label="t('tests', '设备自检')" @submit.prevent="startTest">
            <v-select v-model="testType" name="test_type" :items="testOptions" item-title="title" item-value="value" :label="t('testType', '测试类型')" @update:model-value="precheck = null" />
            <v-checkbox v-model="confirmSingle" :label="t('confirmSingle', '已确认单路供电测试风险')" @update:model-value="precheck = null" />
            <v-btn type="button" variant="outlined" :loading="checking" :disabled="busy" @click="checkTest">{{ t('precheck', '安全预检') }}</v-btn>
            <ul v-if="precheck" class="pl-4 my-3">
              <li v-for="check in precheck.checks" :key="check.check">{{ t(`checks.${check.check}`, check.check) }} · {{ check.ok ? t('passed', '通过') : t('blocked', '未通过') }}</li>
            </ul>
            <v-btn type="submit" color="warning" class="ml-2" :loading="busy" :disabled="busy || !precheck?.allowed">{{ t('startTest', '开始测试') }}</v-btn>
          </v-form>
          <ul v-if="runs.length" class="pl-4 mt-4">
            <li v-for="run in runs" :key="run.id">{{ formatDateTime(run.started_at, '—') }} · {{ run.test_type }} · {{ run.state }}<span v-if="run.result_summary"> · {{ run.result_summary }}</span></li>
          </ul>
          <p v-else class="mt-3">{{ t('noTests', '暂无测试记录') }}</p>
          <v-form v-if="canControl && schedule" :aria-label="t('schedule', '定时自检')" class="mt-4" validate-on="submit" @submit.prevent="saveSchedule">
            <h4 class="text-subtitle-2">{{ t('schedule', '定时自检') }}</h4>
            <v-checkbox v-model="schedule.enabled" :label="t('enabled', '启用定时自检')" />
            <v-select v-model="schedule.test_type" name="schedule_type" :items="testOptions" item-title="title" item-value="value" :label="t('testType', '测试类型')" />
            <v-text-field v-model.number="schedule.interval_days" name="interval_days" type="number" min="1" max="365" required :label="t('interval', '间隔（天）')" :rules="[v => range(v, 1, 365)]" />
            <v-text-field v-model.number="schedule.preferred_hour" name="preferred_hour" type="number" min="0" max="23" required :label="t('hour', '执行时间（UTC 小时）')" :rules="[v => range(v, 0, 23)]" />
            <v-text-field v-model.number="schedule.min_battery_charge" name="min_battery_charge" type="number" min="90" max="100" required :label="t('minCharge', '最低电量（%）')" :rules="[v => range(v, 90, 100)]" />
            <v-text-field v-model.number="schedule.max_ups_load" name="max_ups_load" type="number" min="10" max="80" required :label="t('maxLoad', '最高负载（%）')" :rules="[v => range(v, 10, 80)]" />
            <v-btn type="submit" color="primary" :loading="busy" :disabled="busy">{{ t('saveSchedule', '保存自检计划') }}</v-btn>
          </v-form>
        </v-expansion-panel-text>
      </v-expansion-panel>
    </v-expansion-panels>
  </section>
</template>

<script>
import { formatBrowserDateTime } from './datetime.ts'

export default {
  name: 'UpsHealthPanel',
  inject: { httpClient: { default: null } },
  props: { apiBase: { type: String, required: true }, upsId: { type: String, required: true }, canOperate: Boolean, canControl: Boolean },
  data() {
    return { health: null, batteries: [], maintenance: [], runs: [], schedule: null, battery: { battery_model: '', installed_at: '', expected_lifespan_months: 36, notes: '' }, maintenanceTitle: '', testType: 'quick', confirmSingle: false, precheck: null, loading: false, busy: false, checking: false, error: '', message: '', controller: null }
  },
  computed: {
    base() { return `${this.apiBase}/devices/${encodeURIComponent(this.upsId)}` },
    testOptions() { return ['quick', 'deep', 'panel', 'calibrate'].map(value => ({ value, title: this.t(`types.${value}`, value) })) },
  },
  mounted() { this.load() },
  beforeUnmount() { this.controller?.abort() },
  methods: {
    formatDateTime(value, fallback = '—') { return formatBrowserDateTime(value, fallback) },
    t(key, fallback) { const full = `plugin.ups-core.health.${key}`; return this.$te?.(full) ? this.$t(full) : fallback },
    payload(response) { return response?.data ?? response },
    range(value, min, max) { return (value !== '' && Number.isInteger(Number(value)) && Number(value) >= min && Number(value) <= max) || this.t('invalid', '请检查输入值') },
    resetBattery() { this.battery = { battery_model: '', installed_at: '', expected_lifespan_months: 36, notes: '' } },
    async load() {
      this.controller?.abort()
      const controller = new AbortController()
      this.controller = controller
      this.loading = true
      try {
        const responses = await Promise.all(['health', 'batteries', 'maintenance', 'tests', 'test-schedule'].map(path => this.httpClient.get(`${this.base}/${path}`, { signal: controller.signal })))
        if (controller.signal.aborted) return
        const [health, batteries, maintenance, runs, schedule] = responses.map(this.payload)
        this.health = health; this.batteries = batteries.items || []; this.maintenance = maintenance.items || []; this.runs = runs.items || []; this.schedule = schedule
      } catch (error) { if (!controller.signal.aborted) this.error = error?.message || this.t('loadFailed', '加载失败，请重试') }
      finally { if (this.controller === controller) this.loading = false }
    },
    async mutate(operation) {
      if (this.busy) return
      this.busy = true; this.error = ''; this.message = ''
      try { await operation(); this.precheck = null; this.message = this.t('saved', '操作成功'); await this.load() }
      catch (error) { const message = error?.response?.data?.message; this.error = typeof message === 'string' ? message : typeof error?.message === 'string' ? error.message : this.t('failed', '操作失败，请重试') }
      finally { this.busy = false }
    },
    async saveBattery(event) {
      if (!(await event).valid) return
      const item = this.battery
      const body = { battery_model: item.battery_model, installed_at: item.installed_at || null, expected_lifespan_months: Number(item.expected_lifespan_months), notes: item.notes || '' }
      await this.mutate(async () => { if (item.id) await this.httpClient.put(`${this.apiBase}/batteries/${item.id}`, { ...body, version: item.version }); else await this.httpClient.post(`${this.base}/batteries`, body); this.resetBattery() })
    },
    async saveMaintenance(event) { if (!(await event).valid) return; await this.mutate(async () => { await this.httpClient.post(`${this.base}/maintenance`, { title: this.maintenanceTitle, category: 'inspection' }); this.maintenanceTitle = '' }) },
    async complete(item) { await this.mutate(() => this.httpClient.put(`${this.apiBase}/maintenance/${item.id}`, { status: 'completed', version: item.version })) },
    async remove(kind, item) { await this.mutate(() => this.httpClient.delete(`${this.apiBase}/${kind}/${item.id}`, { data: { version: item.version } })) },
    async checkTest() {
      if (this.checking) return
      this.checking = true; this.error = ''
      try { this.precheck = this.payload(await this.httpClient.get(`${this.base}/tests/precheck`, { params: { test_type: this.testType, confirm_single_path: this.confirmSingle } })) }
      catch (error) { this.error = error?.message || this.t('failed', '操作失败，请重试') }
      finally { this.checking = false }
    },
    async startTest() { if (!this.precheck?.allowed) return; await this.mutate(() => this.httpClient.post(`${this.base}/tests`, { test_type: this.testType, confirm_single_path: this.confirmSingle }, { headers: { 'Idempotency-Key': crypto.randomUUID() } })) },
    async saveSchedule(event) { if (!(await event).valid) return; const s = this.schedule; await this.mutate(() => this.httpClient.put(`${this.base}/test-schedule`, { enabled: s.enabled, test_type: s.test_type, interval_days: Number(s.interval_days), preferred_hour: Number(s.preferred_hour), min_battery_charge: Number(s.min_battery_charge), max_ups_load: Number(s.max_ups_load), version: s.version })) },
  },
}
</script>
