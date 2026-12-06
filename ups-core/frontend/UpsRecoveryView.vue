<template>
  <v-card variant="outlined">
    <v-card-text class="d-flex flex-column ga-4">
      <div class="d-flex align-center justify-space-between ga-2">
        <h2 class="text-h6">{{ t('title', '来电恢复') }}</h2>
        <v-btn type="button" variant="text" :loading="loading" @click="load">{{ t('refresh', '刷新') }}</v-btn>
      </div>
      <v-alert v-if="error" type="error" role="alert">{{ error }}</v-alert>
      <p v-if="message" role="status">{{ message }}</p>
      <v-select v-model="nodeId" :items="nodeOptions" name="recovery_node" :label="t('node', '受保护节点')" @update:model-value="selectNode" />
      <v-form v-if="nodeId" :aria-label="t('title', '来电恢复')" validate-on="submit" @submit.prevent="save">
        <v-radio-group v-model="form.method" :label="t('method', '恢复方式')" :disabled="!canPolicy || saving">
          <v-radio v-for="option in methods" :key="option.value" :value="option.value" :label="option.title" />
        </v-radio-group>
        <template v-if="form.method !== 'none'">
          <v-row>
            <v-col cols="12" sm="4"><v-text-field v-model.number="form.charge" type="number" name="minimum_charge" min="0" max="100" required :rules="[v => numberRule(v, 0, 100)]" :disabled="!canPolicy" :label="t('charge', '恢复最低电量（%）')" /></v-col>
            <v-col cols="12" sm="4"><v-text-field v-model.number="form.stability" type="number" name="stability_seconds" min="30" max="3600" required :rules="[v => numberRule(v, 30, 3600)]" :disabled="!canPolicy" :label="t('stability', '市电稳定时间（秒）')" /></v-col>
            <v-col cols="12" sm="4"><v-text-field v-model.number="form.timeout" type="number" name="recovery_timeout" min="30" max="3600" required :rules="[v => numberRule(v, 30, 3600)]" :disabled="!canPolicy" :label="t('timeout', '等待上线超时（秒）')" /></v-col>
          </v-row>
        </template>
        <template v-if="form.method === 'wol'">
          <v-select v-model="form.sender" :items="senderOptions" name="wol_sender" :disabled="!canPolicy" :label="t('sender', '发送唤醒包的主机')" />
          <v-text-field v-model="form.mac" name="wol_mac" required :rules="[required]" :disabled="!canPolicy" :label="t('mac', '目标网卡 MAC 地址')" autocomplete="off" spellcheck="false" />
          <v-text-field v-model="form.subnet" name="wol_subnet" required :rules="[required]" :disabled="!canPolicy" :label="t('subnet', '目标广播域 CIDR')" placeholder="192.168.10.0/24" spellcheck="false" />
          <v-text-field v-model="form.interfaceIp" name="wol_interface" required :rules="[required]" :disabled="!canPolicy" :label="t('interface', '发送主机在该广播域的网卡 IP')" spellcheck="false" />
        </template>
        <template v-if="form.method === 'ipmi'">
          <v-text-field v-model="form.bmc" name="bmc_host" required :rules="[required]" :disabled="!canPolicy" :label="t('bmc', 'BMC 管理 IP')" spellcheck="false" />
          <v-text-field v-model="form.username" name="bmc_username" required :rules="[required]" :disabled="!canPolicy" :label="t('username', 'BMC 用户名')" autocomplete="off" />
          <v-text-field v-if="canPolicy" v-model="form.password" name="bmc_password" type="password" autocomplete="new-password" maxlength="4096" :required="!form.hasCredentials" :rules="[v => form.hasCredentials || Boolean(v) || t('required', '请填写此项')]" :label="form.hasCredentials ? t('replacePassword', 'BMC 密码（留空保留）') : t('password', 'BMC 密码')" />
        </template>
        <v-btn v-if="canPolicy" type="submit" color="primary" :loading="saving" :disabled="saving">{{ t('save', '保存恢复策略') }}</v-btn>
      </v-form>
      <h3 class="text-subtitle-1">{{ t('history', '恢复记录') }}</h3>
      <p v-if="!actions.length">{{ t('empty', '暂无来电恢复记录') }}</p>
      <v-table v-else>
        <caption>{{ t('history', '恢复记录') }}</caption>
        <thead><tr><th scope="col">{{ t('node', '受保护节点') }}</th><th scope="col">{{ t('state', '状态') }}</th><th scope="col">{{ t('result', '结果') }}</th><th scope="col">{{ t('actions', '操作') }}</th></tr></thead>
        <tbody><tr v-for="action in actions" :key="action.id"><td>{{ nodeName(action.node_uuid) }}</td><td>{{ t(`states.${action.state}`, action.state) }}</td><td>{{ action.error_message ? t(`errors.${action.error_message}`, t('failed', '恢复未完成，请检查设备连接和供电')) : '—' }}</td><td><v-btn v-if="canPolicy && ['failed', 'cancelled'].includes(action.state)" type="button" variant="text" :disabled="saving" :aria-label="`${t('retry', '重试')} ${nodeName(action.node_uuid)}`" @click="retry(action)">{{ t('retry', '重试') }}</v-btn></td></tr></tbody>
      </v-table>
    </v-card-text>
  </v-card>
</template>

<script>
export default {
  name: 'UpsRecoveryView',
  inject: { httpClient: { default: null } },
  props: { apiBase: { type: String, required: true }, visibleNodes: { type: Array, default: () => [] }, canPolicy: Boolean },
  data() { return { requirements: [], actions: [], nodeId: '', form: {}, loading: false, saving: false, error: '', message: '', controller: null } },
  computed: {
    nodeOptions() { const map = new Map(); for (const node of this.visibleNodes) { const id = node.nodeUuid || node.node_uuid || node.id; if (id) map.set(String(id), { title: node.name || String(id), value: String(id) }) } for (const row of this.requirements) if (!map.has(row.node_uuid)) map.set(row.node_uuid, { title: row.node_uuid, value: row.node_uuid }); return [...map.values()] },
    senderOptions() { return [{ title: this.t('host', '管理平台宿主机'), value: '' }, ...this.nodeOptions.filter(node => node.value !== this.nodeId)] },
    methods() { return [{ value: 'none', title: this.t('disabled', '不自动恢复') }, { value: 'auto', title: this.t('automatic', 'UPS 来电恢复与 BIOS 来电开机') }, { value: 'ups_delay', title: this.t('upsDelay', '恢复 UPS 输出后等待节点开机') }, { value: 'wol', title: this.t('wol', '网络唤醒（WoL）') }, { value: 'ipmi', title: this.t('ipmi', 'IPMI 开机') }] },
  },
  mounted() { this.load() },
  beforeUnmount() { this.controller?.abort() },
  methods: {
    t(key, fallback) { const full = `plugin.ups-core.recovery.${key}`; return this.$te?.(full) ? this.$t(full) : fallback },
    errorText(error) { const message = error?.response?.data?.message; return typeof message === 'string' ? message : typeof error?.message === 'string' ? error.message : this.t('saveFailed', '保存失败，请重试') },
    required(value) { return Boolean(String(value || '').trim()) || this.t('required', '请填写此项') },
    numberRule(value, min, max) { return (value !== '' && Number.isInteger(Number(value)) && Number(value) >= min && Number(value) <= max) || this.t('invalid', '请检查输入值') },
    nodeName(id) { return this.nodeOptions.find(node => node.value === id)?.title || id },
    selectNode() { const row = this.requirements.find(item => item.node_uuid === this.nodeId); const p = row?.recovery_params || {}; this.error = ''; this.form = { method: row?.recovery_method || 'none', charge: p.min_battery_charge ?? 90, stability: p.stability_seconds ?? 30, timeout: p.timeout_seconds ?? 300, mac: p.mac_address || '', subnet: p.subnet_cidr || '', interfaceIp: p.interface_ip || '', sender: p.sender_node_uuid || '', bmc: p.bmc_host || '', username: p.username || '', password: '', hasCredentials: Boolean(row?.has_credentials) } },
    async load() { this.controller?.abort(); const controller = new AbortController(); this.controller = controller; this.loading = true; try { const response = await this.httpClient.get(`${this.apiBase}/recovery`, { signal: controller.signal }); if (controller.signal.aborted) return; const data = response?.data ?? response; this.requirements = data.requirements || []; this.actions = data.actions || []; if (!this.nodeId && this.nodeOptions.length) { this.nodeId = this.nodeOptions[0].value; this.selectNode() } } catch (error) { if (!controller.signal.aborted) this.error = error?.message || this.t('loadFailed', '加载失败，请重试') } finally { if (this.controller === controller) this.loading = false } },
    async save(event) {
      if (this.saving || !(await event).valid) return
      const node = this.nodeId
      const f = { ...this.form }
      const existing = this.requirements.find(item => item.node_uuid === node)
      const params = f.method === 'none' ? {} : { min_battery_charge: Number(f.charge), stability_seconds: Number(f.stability), timeout_seconds: Number(f.timeout) }
      if (f.method === 'wol') Object.assign(params, { mac_address: f.mac, subnet_cidr: f.subnet, interface_ip: f.interfaceIp, sender_node_uuid: f.sender, port: 9 })
      if (f.method === 'ipmi') Object.assign(params, { bmc_host: f.bmc, username: f.username, port: 623 })
      const body = { min_supplies: existing?.min_supplies ?? 1, priority: existing?.priority ?? 100, shutdown_seconds: existing?.shutdown_seconds ?? 120, depends_on: existing?.depends_on || [], recovery_method: f.method, recovery_params: params, ...(existing ? { version: existing.version } : {}), ...(f.method === 'ipmi' && f.password ? { recovery_password: f.password } : {}) }
      this.saving = true; this.error = ''; this.message = ''
      try { await this.httpClient.put(`${this.apiBase}/node-requirements/${encodeURIComponent(node)}`, body); this.form.password = ''; await this.load(); if (node === this.nodeId) this.selectNode(); this.message = this.t('saved', '恢复策略已保存') } catch (error) { this.error = this.errorText(error) } finally { this.saving = false }
    },
    async retry(action) { if (this.saving) return; this.saving = true; this.error = ''; try { await this.httpClient.post(`${this.apiBase}/recovery/${action.id}/retry`, { version: action.version }); await this.load() } catch (error) { this.error = this.errorText(error) } finally { this.saving = false } },
  },
}
</script>
