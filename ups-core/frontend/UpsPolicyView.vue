<template>
  <div class="ups-policy-view d-flex flex-column ga-4">
    <v-alert type="info" variant="tonal" density="compact">{{ tr('plugin.ups-core.offlineProtectionScope', '跨主机失联只告警。离线关机须使用本机有效采样和非试运行策略，且不依赖平台审批、其他节点或前置动作。') }}</v-alert>
    <!-- 策略列表卡片（单行规则展示） -->
    <v-card variant="outlined" class="ups-surface-card">
      <v-card-text class="py-3 px-4">
        <div class="d-flex flex-wrap align-center justify-space-between ga-2 mb-3">
          <div class="d-flex align-center ga-2">
            <span class="text-subtitle-2 font-weight-bold">
              {{ tr('plugin.ups-core.policy.title', '自动保护策略') }}
            </span>
            <v-chip size="x-small" variant="tonal">{{ policies.length }}</v-chip>
          </div>
          <div class="d-flex align-center ga-2">
            <v-btn
              size="small"
              variant="text"
              prepend-icon="mdi-refresh"
              :loading="loading"
              @click="loadAll"
            >
              {{ tr('plugin.ups-core.actions.refresh', '刷新') }}
            </v-btn>
            <v-btn
              v-if="canPolicy"
              size="small"
              color="primary"
              prepend-icon="mdi-plus"
              class="ups-create-policy-btn"
              @click="openCreatePolicyDialog"
            >
              {{ tr('plugin.ups-core.policy.create', '新建策略') }}
            </v-btn>
          </div>
        </div>

        <v-alert v-if="errorMessage" type="error" variant="tonal" density="compact" class="mb-3">
          {{ errorMessage }}
        </v-alert>

        <v-skeleton-loader v-if="loading && !policies.length" type="list-item-two-line@3" />

        <div v-else-if="!policies.length" class="text-center py-6 text-body-2 text-medium-emphasis">
          <StateIllustration name="no-policies" :width="140" />
          {{ tr('plugin.ups-core.policy.empty', '暂无保护策略，点击右上角「新建策略」添加自动保护规则') }}
        </div>

        <div v-else class="d-flex flex-column ga-2">
          <div
            v-for="policy in policies"
            :key="policy.id"
            class="ups-policy-row d-flex flex-wrap align-center justify-space-between ga-3 px-3 py-2 rounded"
          >
            <!-- 名称与作用域 -->
            <div class="ups-policy-col-name d-flex flex-wrap align-center ga-2">
              <span class="text-body-2 font-weight-medium">{{ policy.name }}</span>
              <v-chip size="x-small" variant="tonal" :color="policy.scope_kind === 'global' ? 'primary' : 'default'">
                {{ scopeLabel(policy) }}
              </v-chip>
              <v-chip v-if="policy.dry_run" size="x-small" variant="tonal" color="warning">
                {{ tr('plugin.ups-core.policy.dryRun', '试运行') }}
              </v-chip>
              <span class="text-caption text-medium-emphasis">
                {{ tr('plugin.ups-core.policy.cooldown', '冷却') }} {{ policy.cooldown_seconds ?? 300 }}s
              </span>
            </div>

            <!-- 单行规则链：触发条件 → 动作链（延时/优先级） -->
            <div class="ups-policy-col-chain text-body-2 text-medium-emphasis flex-grow-1">
              {{ formatRuleChain(policy.rules) }}
            </div>

            <!-- 开关 + 编辑/删除 -->
            <div class="d-flex align-center ga-1 flex-shrink-0">
              <v-switch
                :model-value="Boolean(policy.enabled)"
                :disabled="!canPolicy || togglingId === policy.id"
                density="compact"
                color="primary"
                hide-details
                class="ups-policy-toggle mr-1"
                @update:model-value="togglePolicyEnabled(policy, $event)"
              />
              <v-btn
                v-if="canPolicy"
                icon="mdi-pencil-outline"
                size="x-small"
                variant="text"
                class="ups-edit-policy-btn"
                @click="openEditPolicyDialog(policy)"
              />
              <v-btn
                v-if="canPolicy"
                icon="mdi-delete-outline"
                size="x-small"
                variant="text"
                color="error"
                class="ups-delete-policy-btn"
                @click="askDeletePolicy(policy)"
              />
            </div>
          </div>
        </div>
      </v-card-text>
    </v-card>

    <!-- 最近保护执行记录 -->
    <v-card variant="outlined" class="ups-surface-card ups-protection-runs-section">
      <v-card-text class="py-3 px-4">
        <div class="d-flex align-center justify-space-between mb-2">
          <span class="text-subtitle-2 font-weight-bold">
            {{ tr('plugin.ups-core.policy.runsTitle', '最近保护执行记录') }}
          </span>
          <v-btn size="x-small" variant="text" prepend-icon="mdi-refresh" :loading="runsLoading" @click="loadRuns">
            {{ tr('plugin.ups-core.actions.refresh', '刷新') }}
          </v-btn>
        </div>

        <v-table density="compact" class="ups-protection-runs-table">
          <thead>
            <tr>
              <th>{{ tr('plugin.ups-core.policy.name', '策略') }}</th>
              <th>UPS</th>
              <th>{{ tr('plugin.ups-core.policy.triggerCondition', '触发原因') }}</th>
              <th>{{ tr('plugin.ups-core.table.status', '状态') }}</th>
              <th>{{ tr('plugin.ups-core.drawer.lastSeen', '开始时间') }}</th>
              <th class="text-right">{{ tr('plugin.ups-core.table.actions', '操作') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-if="!runs.length">
              <td colspan="6" class="text-center py-5 text-caption text-medium-emphasis">
                {{ tr('plugin.ups-core.policy.runsEmpty', '暂无保护执行记录') }}
              </td>
            </tr>
            <tr v-for="run in runs" :key="run.id" class="ups-protection-run-row">
              <td class="text-body-2">{{ run.policy_name || policyNameById(run.policy_id) }}</td>
              <td class="text-body-2">{{ run.ups_name || upsNameById(run.ups_id) }}</td>
              <td class="text-caption text-medium-emphasis">{{ run.trigger_reason || '-' }}</td>
              <td>
                <v-chip size="x-small" variant="tonal" :color="runStateColor(run.state)">
                  {{ runStateLabel(run.state) }}
                </v-chip>
              </td>
              <td class="text-caption text-medium-emphasis">
                {{ formatDateTime(run.started_at, '-') }}
              </td>
              <td class="text-right">
                <v-btn
                  v-if="canPolicy && isCancellableRun(run)"
                  size="x-small"
                  variant="tonal"
                  color="warning"
                  class="ups-cancel-run-btn"
                  :loading="cancellingRunId === run.id"
                  @click="cancelProtectionRun(run)"
                >
                  {{ tr('plugin.ups-core.policy.cancelRun', '取消') }}
                </v-btn>
                <span v-else class="text-caption text-medium-emphasis">--</span>
              </td>
            </tr>
          </tbody>
        </v-table>
      </v-card-text>
    </v-card>

    <!-- 单个新建 / 编辑策略表单对话框（无嵌套 tabs） -->
    <v-dialog v-model="policyDialog.open" max-width="760" persistent>
      <v-card class="ups-policy-dialog">
        <v-card-title>
          {{ policyDialog.editingId ? tr('plugin.ups-core.policy.edit', '编辑策略') : tr('plugin.ups-core.policy.create', '新建策略') }}
        </v-card-title>
        <v-card-text>
          <v-form ref="policyForm">
            <v-row dense>
              <v-col cols="12" sm="6">
                <v-text-field
                  v-model="policyDialog.name"
                  :label="tr('plugin.ups-core.policy.name', '策略名称')"
                  :rules="[v => !!String(v || '').trim() || '必填']"
                  density="compact"
                  variant="outlined"
                />
              </v-col>
              <v-col cols="12" sm="3">
                <v-select
                  v-model="policyDialog.scopeKind"
                  :label="tr('plugin.ups-core.policy.scopeKind', '作用域')"
                  :items="scopeOptions"
                  item-title="title"
                  item-value="value"
                  density="compact"
                  variant="outlined"
                />
              </v-col>
              <v-col cols="12" sm="3">
                <v-text-field
                  v-model.number="policyDialog.cooldownSeconds"
                  type="number"
                  min="0"
                  :label="tr('plugin.ups-core.policy.cooldown', '冷却时间（秒）')"
                  density="compact"
                  variant="outlined"
                />
              </v-col>

              <v-col v-if="policyDialog.scopeKind !== 'global'" cols="12">
                <v-select
                  v-model="policyDialog.targetUpsIds"
                  :label="tr('plugin.ups-core.policy.targetUps', '目标 UPS')"
                  :items="upsOptions"
                  item-title="name"
                  item-value="id"
                  multiple
                  chips
                  clearable
                  density="compact"
                  variant="outlined"
                />
              </v-col>

              <v-col cols="6" sm="3">
                <v-switch
                  v-model="policyDialog.enabled"
                  :label="tr('plugin.ups-core.policy.enabled', '启用策略')"
                  density="compact"
                  color="primary"
                  hide-details
                />
              </v-col>
              <v-col cols="6" sm="3">
                <v-switch
                  v-model="policyDialog.dryRun"
                  :label="tr('plugin.ups-core.policy.dryRun', '试运行')"
                  density="compact"
                  color="warning"
                  hide-details
                />
              </v-col>
            </v-row>

            <v-divider class="my-3" />

            <div class="d-flex align-center justify-space-between mb-2">
              <span class="text-subtitle-2 font-weight-bold">
                {{ tr('plugin.ups-core.policy.rulesTitle', '保护规则链') }}
              </span>
              <v-btn
                size="x-small"
                variant="tonal"
                color="primary"
                prepend-icon="mdi-plus"
                class="ups-add-rule-btn"
                @click="addRuleRow"
              >
                {{ tr('plugin.ups-core.policy.addRule', '添加规则') }}
              </v-btn>
            </div>

            <div class="d-flex flex-column ga-2">
              <div
                v-for="(rule, idx) in policyDialog.rules"
                :key="rule.clientKey"
                class="ups-rule-editor-row pa-3 rounded"
              >
                <v-row dense align="center">
                  <v-col cols="12" sm="3">
                    <v-select
                      v-model="rule.condition"
                      :label="tr('plugin.ups-core.policy.triggerCondition', '触发条件')"
                      :items="triggerOptions"
                      item-title="title"
                      item-value="value"
                      density="compact"
                      variant="outlined"
                      hide-details
                      @update:model-value="onConditionChange(rule)"
                    />
                  </v-col>
                  <v-col v-if="needsThreshold(rule.condition)" cols="6" sm="2">
                    <v-text-field
                      v-model.number="rule.threshold"
                      type="number"
                      min="0"
                      :label="tr('plugin.ups-core.policy.threshold', '阈值')"
                      density="compact"
                      variant="outlined"
                      hide-details
                    />
                  </v-col>
                  <v-col cols="12" :sm="needsThreshold(rule.condition) ? 3 : 4">
                    <v-select
                      v-model="rule.action_kind"
                      :label="tr('plugin.ups-core.policy.actionKind', '执行动作')"
                      :items="actionOptions"
                      item-title="title"
                      item-value="value"
                      density="compact"
                      variant="outlined"
                      hide-details
                    />
                  </v-col>
                  <v-col cols="6" sm="2">
                    <v-text-field
                      v-model.number="rule.delay_seconds"
                      type="number"
                      min="0"
                      :label="tr('plugin.ups-core.policy.delaySeconds', '延时（秒）')"
                      density="compact"
                      variant="outlined"
                      hide-details
                    />
                  </v-col>
                  <v-col cols="6" sm="2">
                    <v-text-field
                      v-model.number="rule.priority"
                      type="number"
                      min="1"
                      :label="tr('plugin.ups-core.policy.priority', '优先级')"
                      density="compact"
                      variant="outlined"
                      hide-details
                    />
                  </v-col>
                  <v-col v-if="rule.action_kind === 'run_hook'" cols="12" sm="6">
                    <v-text-field
                      v-model="rule.hook_path"
                      :label="tr('plugin.ups-core.policy.hookPath', 'Hook 脚本绝对路径')"
                      placeholder="/usr/local/bin/ups-hook.sh"
                      density="compact"
                      variant="outlined"
                      hide-details
                    />
                  </v-col>
                  <v-col cols="10" :sm="rule.action_kind === 'run_hook' ? 5 : 6">
                    <v-select
                      v-model="rule.depends_on_rule_id"
                      :label="tr('plugin.ups-core.policy.dependsOnRule', '依赖规则')"
                      :items="dependencyRuleOptions(idx)"
                      item-title="title"
                      item-value="value"
                      clearable
                      density="compact"
                      variant="outlined"
                      hide-details
                    />
                  </v-col>
                  <v-col cols="2" sm="1" class="d-flex justify-end">
                    <v-btn
                      v-if="policyDialog.rules.length > 1"
                      icon="mdi-close"
                      size="x-small"
                      variant="text"
                      color="error"
                      @click="removeRuleRow(idx)"
                    />
                  </v-col>
                </v-row>
              </div>
            </div>
          </v-form>
        </v-card-text>
        <v-card-actions>
          <v-spacer />
          <v-btn variant="text" @click="policyDialog.open = false">
            {{ tr('plugin.ups-core.actions.cancel', '取消') }}
          </v-btn>
          <v-btn
            color="primary"
            class="ups-save-policy-btn"
            :loading="policyDialog.saving"
            @click="submitPolicyDialog"
          >
            {{ tr('plugin.ups-core.actions.save', '保存') }}
          </v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>

    <!-- 删除策略确认对话框 -->
    <v-dialog v-model="deleteDialog.open" max-width="420">
      <v-card>
        <v-card-title>{{ tr('plugin.ups-core.actions.delete', '删除') }}</v-card-title>
        <v-card-text>
          {{ tr('plugin.ups-core.policy.deleteConfirm', '确定删除保护策略「{name}」吗？').replace('{name}', deleteDialog.item?.name || '') }}
        </v-card-text>
        <v-card-actions>
          <v-spacer />
          <v-btn variant="text" @click="deleteDialog.open = false">
            {{ tr('plugin.ups-core.actions.cancel', '取消') }}
          </v-btn>
          <v-btn color="error" :loading="deleteDialog.saving" @click="confirmDeletePolicy">
            {{ tr('plugin.ups-core.actions.delete', '删除') }}
          </v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>
  </div>
</template>

<script>
import { StateIllustration } from '@tenon/plugin-ui'
import { formatBrowserDateTime } from './datetime.ts'

const THRESHOLD_TRIGGERS = new Set(['low_battery', 'runtime_below', 'overload'])
const CANCELLABLE_STATES = new Set(['pending', 'running', 'queued', 'waiting', 'scheduled', 'executing'])
let nextRuleKeySeq = 1

export default {
  components: { StateIllustration },
  name: 'UpsPolicyView',
  inject: {
    httpClient: { default: null },
    pluginFrontendHost: { default: null },
  },
  props: {
    apiBase: { type: String, default: '' },
    canPolicy: { type: Boolean, default: false },
    upsOptions: { type: Array, default: () => [] },
  },
  emits: ['notify'],
  data() {
    return {
      loading: false,
      runsLoading: false,
      errorMessage: '',
      policies: [],
      runs: [],
      togglingId: '',
      cancellingRunId: '',
      policyDialog: this.emptyPolicyDialog(),
      deleteDialog: { open: false, saving: false, item: null },
    }
  },
  computed: {
    scopeOptions() {
      return [
        { title: this.tr('plugin.ups-core.policy.scopeGlobal', '全局 UPS'), value: 'global' },
        { title: this.tr('plugin.ups-core.policy.scopeUps', '指定 UPS'), value: 'ups' },
      ]
    },
    triggerOptions() {
      return [
        { title: this.tr('plugin.ups-core.policy.triggers.on_battery', '电池供电'), value: 'on_battery' },
        { title: this.tr('plugin.ups-core.policy.triggers.low_battery', '低电量'), value: 'low_battery' },
        { title: this.tr('plugin.ups-core.policy.triggers.runtime_below', '续航不足'), value: 'runtime_below' },
        { title: this.tr('plugin.ups-core.policy.triggers.overload', '过载'), value: 'overload' },
        { title: this.tr('plugin.ups-core.policy.triggers.fault', '硬件故障'), value: 'fault' },
        { title: this.tr('plugin.ups-core.policy.triggers.comm_lost', '通信失联'), value: 'comm_lost' },
      ]
    },
    actionOptions() {
      return [
        { title: this.tr('plugin.ups-core.policy.actions.alert', '发送告警'), value: 'alert' },
        { title: this.tr('plugin.ups-core.policy.actions.stop_tasks', '停止节点任务'), value: 'stop_tasks' },
        { title: this.tr('plugin.ups-core.policy.actions.stop_vms', '关闭虚拟机/容器'), value: 'stop_vms' },
        { title: this.tr('plugin.ups-core.policy.actions.run_hook', '执行 Hook'), value: 'run_hook' },
        { title: this.tr('plugin.ups-core.policy.actions.shutdown_node', '关闭受管节点'), value: 'shutdown_node' },
        { title: this.tr('plugin.ups-core.policy.actions.ups_shutdown_return', 'UPS 延时断电重启'), value: 'ups_shutdown_return' },
      ]
    },
  },
  mounted() {
    this.loadAll()
  },
  methods: {
    formatDateTime(value, fallback = '-') {
      return formatBrowserDateTime(value, fallback)
    },
    tr(key, fallback) {
      if (typeof this.$te === 'function' && this.$te(key)) {
        return this.$t(key)
      }
      return fallback
    },
    requireClient() {
      if (!this.httpClient || typeof this.httpClient.get !== 'function') {
        throw new Error('插件 HTTP 客户端未注入')
      }
      return this.httpClient
    },
    payloadOf(response) {
      return response?.data ?? response
    },
    notify(message, color = 'success') {
      this.$emit('notify', message, color)
    },
    newRuleRow(overrides = {}) {
      return {
        clientKey: `rule-${nextRuleKeySeq++}`,
        id: '',
        condition: 'on_battery',
        threshold: 20,
        action_kind: 'alert',
        hook_path: '',
        delay_seconds: 0,
        priority: 100,
        depends_on_rule_id: null,
        require_approval: false,
        enabled: true,
        ...overrides,
      }
    },
    emptyPolicyDialog() {
      return {
        open: false,
        saving: false,
        editingId: null,
        version: 1,
        name: '',
        scopeKind: 'global',
        targetUpsIds: [],
        dryRun: false,
        cooldownSeconds: 300,
        enabled: true,
        rules: [this.newRuleRow()],
      }
    },
    needsThreshold(condition) {
      return THRESHOLD_TRIGGERS.has(String(condition || ''))
    },
    onConditionChange(rule) {
      if (rule.condition === 'low_battery' && (rule.threshold == null || rule.threshold === '')) {
        rule.threshold = 20
      } else if (rule.condition === 'runtime_below' && (rule.threshold == null || rule.threshold === '')) {
        rule.threshold = 300
      } else if (rule.condition === 'overload' && (rule.threshold == null || rule.threshold === '')) {
        rule.threshold = 90
      }
    },
    parseJsonField(raw, fallback) {
      if (raw && typeof raw === 'object') return raw
      if (typeof raw === 'string') {
        try {
          return JSON.parse(raw)
        } catch {
          return fallback
        }
      }
      return fallback
    },
    extractRuleFields(rule) {
      const triggerExpr = this.parseJsonField(rule.trigger_expr ?? rule.trigger_expr_json, {})
      const triggerParams = this.parseJsonField(rule.trigger_params, {})
      const actionParams = this.parseJsonField(rule.action_params ?? rule.action_params_json, {})
      const condition = rule.trigger_kind || triggerExpr.condition || triggerExpr.type || triggerExpr.metric || 'on_battery'
      const threshold = triggerParams.threshold ?? triggerExpr.threshold ?? triggerExpr.value ?? 20
      const depIds = Array.isArray(rule.depends_on_rule_ids)
        ? rule.depends_on_rule_ids
        : Array.isArray(actionParams.depends_on_rule_ids)
          ? actionParams.depends_on_rule_ids
          : []
      return {
        id: rule.id || '',
        condition,
        threshold,
        action_kind: rule.action_kind || 'alert',
        hook_path: actionParams.hook_path || actionParams.path || '',
        delay_seconds: rule.delay_seconds ?? actionParams.delay_seconds ?? actionParams.delay ?? 0,
        priority: rule.priority ?? actionParams.priority ?? 100,
        depends_on_rule_id: depIds[0] || actionParams.depends_on_rule_id || actionParams.depends_on || null,
        require_approval: Boolean(rule.require_approval),
        enabled: rule.enabled !== false,
      }
    },
    normalizeRule(rule) {
      return this.newRuleRow(this.extractRuleFields(rule))
    },
    triggerLabel(condition) {
      const map = {
        on_battery: this.tr('plugin.ups-core.policy.triggers.on_battery', '电池供电'),
        low_battery: this.tr('plugin.ups-core.policy.triggers.low_battery', '低电量'),
        runtime_below: this.tr('plugin.ups-core.policy.triggers.runtime_below', '续航不足'),
        overload: this.tr('plugin.ups-core.policy.triggers.overload', '过载'),
        fault: this.tr('plugin.ups-core.policy.triggers.fault', '硬件故障'),
        comm_lost: this.tr('plugin.ups-core.policy.triggers.comm_lost', '通信失联'),
      }
      return map[condition] || condition || '-'
    },
    actionLabel(actionKind) {
      const map = {
        alert: this.tr('plugin.ups-core.policy.actions.alert', '发送告警'),
        stop_tasks: this.tr('plugin.ups-core.policy.actions.stop_tasks', '停止节点任务'),
        stop_vms: this.tr('plugin.ups-core.policy.actions.stop_vms', '关闭虚拟机/容器'),
        run_hook: this.tr('plugin.ups-core.policy.actions.run_hook', '执行 Hook'),
        shutdown_node: this.tr('plugin.ups-core.policy.actions.shutdown_node', '关闭受管节点'),
        ups_shutdown_return: this.tr('plugin.ups-core.policy.actions.ups_shutdown_return', 'UPS 延时断电重启'),
      }
      return map[actionKind] || actionKind || '-'
    },
    scopeLabel(policy) {
      if ((policy.scope_kind || 'global') === 'global') {
        return this.tr('plugin.ups-core.policy.scopeGlobal', '全局 UPS')
      }
      const ids = this.parseJsonField(policy.target_ups_ids ?? policy.target_ups_ids_json, [])
      return `${this.tr('plugin.ups-core.policy.scopeUps', '指定 UPS')} (${Array.isArray(ids) ? ids.length : 0})`
    },
    formatRuleChain(rules) {
      if (!Array.isArray(rules) || !rules.length) return '-'
      return rules
        .map((raw) => {
          const r = this.extractRuleFields(raw)
          const condSuffix = this.needsThreshold(r.condition) ? ` (${r.threshold})` : ''
          return `${this.triggerLabel(r.condition)}${condSuffix} → ${this.actionLabel(r.action_kind)} (${r.delay_seconds}s / P${r.priority})`
        })
        .join(' | ')
    },
    dependencyRuleOptions(currentIdx) {
      return this.policyDialog.rules
        .map((r, idx) => ({
          idx,
          value: r.id || `rule_${idx}`,
          title: `#${idx + 1} ${this.triggerLabel(r.condition)} → ${this.actionLabel(r.action_kind)}`,
        }))
        .filter((item) => item.idx !== currentIdx)
    },
    policyNameById(policyId) {
      const hit = this.policies.find((p) => String(p.id) === String(policyId))
      return hit?.name || String(policyId || '-')
    },
    upsNameById(upsId) {
      const hit = (this.upsOptions || []).find((u) => String(u.id) === String(upsId))
      return hit?.name || String(upsId || '-')
    },
    runStateColor(state) {
      const s = String(state || '').toLowerCase()
      if (s === 'completed') return 'success'
      if (s === 'failed') return 'error'
      if (s === 'pending' || s === 'running' || s === 'executing') return 'warning'
      return 'default'
    },
    runStateLabel(state) {
      const s = String(state || '').toLowerCase()
      return this.tr(`plugin.ups-core.policy.runStates.${s}`, state || '-')
    },
    isCancellableRun(run) {
      return CANCELLABLE_STATES.has(String(run?.state || '').toLowerCase())
    },
    async loadAll() {
      await Promise.all([this.loadPolicies(), this.loadRuns()])
    },
    async loadPolicies() {
      if (!this.apiBase) return
      this.loading = true
      this.errorMessage = ''
      try {
        const resp = await this.requireClient().get(`${this.apiBase}/policies`)
        const payload = this.payloadOf(resp) || {}
        this.policies = Array.isArray(payload.items) ? payload.items : Array.isArray(payload) ? payload : []
      } catch (err) {
        this.errorMessage = err?.message || '加载保护策略失败'
      } finally {
        this.loading = false
      }
    },
    async loadRuns() {
      if (!this.apiBase) return
      this.runsLoading = true
      try {
        const resp = await this.requireClient().get(`${this.apiBase}/protection-runs`)
        const payload = this.payloadOf(resp) || {}
        this.runs = Array.isArray(payload.items) ? payload.items : Array.isArray(payload) ? payload : []
      } catch {
        this.runs = []
      } finally {
        this.runsLoading = false
      }
    },
    openCreatePolicyDialog() {
      if (!this.canPolicy) return
      this.policyDialog = this.emptyPolicyDialog()
      this.policyDialog.open = true
    },
    openEditPolicyDialog(policy) {
      if (!this.canPolicy) return
      const targetIds = this.parseJsonField(policy.target_ups_ids ?? policy.target_ups_ids_json, [])
      const rules = Array.isArray(policy.rules) && policy.rules.length
        ? policy.rules.map((r) => this.normalizeRule(r))
        : [this.newRuleRow()]
      this.policyDialog = {
        open: true,
        saving: false,
        editingId: policy.id,
        version: policy.version ?? 1,
        name: policy.name || '',
        scopeKind: policy.scope_kind || 'global',
        targetUpsIds: Array.isArray(targetIds) ? [...targetIds] : [],
        dryRun: Boolean(policy.dry_run),
        cooldownSeconds: policy.cooldown_seconds ?? 300,
        enabled: policy.enabled !== false,
        rules,
      }
    },
    addRuleRow() {
      this.policyDialog.rules.push(this.newRuleRow())
    },
    removeRuleRow(idx) {
      if (this.policyDialog.rules.length <= 1) return
      this.policyDialog.rules.splice(idx, 1)
    },
    async submitPolicyDialog() {
      if (!this.canPolicy) return
      const form = this.$refs.policyForm
      if (form && typeof form.validate === 'function') {
        const result = await form.validate()
        if (!result?.valid) return
      }
      if (!String(this.policyDialog.name || '').trim()) {
        this.notify('策略名称不能为空', 'warning')
        return
      }
      this.policyDialog.saving = true
      try {
        const body = {
          name: String(this.policyDialog.name).trim(),
          scope_kind: this.policyDialog.scopeKind,
          target_ups_ids: this.policyDialog.scopeKind === 'global' ? [] : [...(this.policyDialog.targetUpsIds || [])],
          dry_run: Boolean(this.policyDialog.dryRun),
          cooldown_seconds: Math.max(0, Number(this.policyDialog.cooldownSeconds ?? 300)),
          enabled: Boolean(this.policyDialog.enabled),
          rules: this.policyDialog.rules.map((r, idx) => ({
            id: r.id || `rule_${idx}`,
            order_index: idx,
            trigger_kind: r.condition,
            trigger_params: this.needsThreshold(r.condition) ? { threshold: Number(r.threshold ?? 0) } : {},
            action_kind: r.action_kind,
            action_params:
              r.action_kind === 'run_hook' && String(r.hook_path || '').trim()
                ? { hook_path: String(r.hook_path).trim() }
                : {},
            delay_seconds: Math.max(0, Number(r.delay_seconds ?? 0)),
            priority: Math.max(0, Number(r.priority ?? 100)),
            depends_on_rule_ids: r.depends_on_rule_id ? [String(r.depends_on_rule_id)] : [],
            require_approval: Boolean(r.require_approval),
            enabled: r.enabled !== false,
          })),
        }
        if (this.policyDialog.editingId) {
          await this.requireClient().patch(`${this.apiBase}/policies/${this.policyDialog.editingId}`, {
            ...body,
            version: Number(this.policyDialog.version || 1),
          })
        } else {
          await this.requireClient().post(`${this.apiBase}/policies`, body)
        }
        this.policyDialog.open = false
        this.notify(this.tr('plugin.ups-core.policy.saved', '保护策略已保存'))
        await this.loadPolicies()
      } catch (err) {
        this.notify(err?.message || '保存保护策略失败', 'error')
      } finally {
        this.policyDialog.saving = false
      }
    },
    async togglePolicyEnabled(policy, nextVal) {
      if (!this.canPolicy) return
      const targetEnabled = typeof nextVal === 'boolean' ? nextVal : !policy.enabled
      this.togglingId = policy.id
      try {
        await this.requireClient().patch(`${this.apiBase}/policies/${policy.id}`, {
          version: Number(policy.version || 1),
          enabled: targetEnabled,
        })
        await this.loadPolicies()
      } catch (err) {
        this.notify(err?.message || '切换策略状态失败', 'error')
      } finally {
        this.togglingId = ''
      }
    },
    askDeletePolicy(policy) {
      if (!this.canPolicy) return
      this.deleteDialog = { open: true, saving: false, item: policy }
    },
    async confirmDeletePolicy() {
      const target = this.deleteDialog.item
      if (!this.canPolicy || !target) return
      this.deleteDialog.saving = true
      try {
        await this.requireClient().delete(`${this.apiBase}/policies/${target.id}`, {
          data: { version: Number(target.version || 1) },
        })
        this.deleteDialog.open = false
        this.notify(this.tr('plugin.ups-core.policy.deleted', '保护策略已删除'))
        await this.loadPolicies()
      } catch (err) {
        this.notify(err?.message || '删除策略失败', 'error')
      } finally {
        this.deleteDialog.saving = false
      }
    },
    async cancelProtectionRun(run) {
      if (!this.canPolicy || !run?.id) return
      this.cancellingRunId = run.id
      try {
        await this.requireClient().post(`${this.apiBase}/protection-runs/${run.id}/cancel`, {})
        this.notify(this.tr('plugin.ups-core.policy.runCancelled', '保护执行已取消'))
        await this.loadRuns()
      } catch (err) {
        this.notify(err?.message || '取消保护执行失败', 'error')
      } finally {
        this.cancellingRunId = ''
      }
    },
  },
}
</script>

<style scoped>
.ups-surface-card {
  background-color: rgb(var(--v-theme-surface));
}

.ups-policy-row {
  border: 1px solid rgba(var(--v-theme-on-surface), 0.12);
  background-color: rgba(var(--v-theme-on-surface), 0.02);
}

.ups-policy-col-name {
  min-width: 210px;
}

.ups-policy-col-chain {
  min-width: 240px;
}

.ups-rule-editor-row {
  border: 1px solid rgba(var(--v-theme-on-surface), 0.12);
  background-color: rgba(var(--v-theme-on-surface), 0.02);
}
</style>
