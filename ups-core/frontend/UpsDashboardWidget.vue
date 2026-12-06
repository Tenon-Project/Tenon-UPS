<template>
  <v-card class="ups-dashboard-widget h-100 d-flex flex-column" variant="flat">
    <v-card-title class="d-flex align-center justify-space-between py-3 px-4">
      <div class="d-flex align-center ga-2">
        <v-icon icon="mdi-battery-alert-variant-outline" color="warning" size="20" />
        <span class="text-subtitle-1 font-weight-medium">{{ tr('plugin.ups-core.widget.title', 'UPS 电源健康') }}</span>
      </div>
      <v-btn
        size="x-small"
        variant="text"
        color="primary"
        @click="openUpsPage"
      >
        {{ tr('plugin.ups-core.widget.openPage', '进入 UPS 管理') }}
      </v-btn>
    </v-card-title>

    <v-card-text class="pt-0 px-4 pb-3 flex-grow-1 d-flex flex-column ga-3">
      <div class="d-flex flex-wrap ga-2">
        <v-chip size="small" variant="tonal" color="primary">
          {{ tr('plugin.ups-core.kpi.total', '总数') }}: {{ summary.total }}
        </v-chip>
        <v-chip size="small" variant="tonal" :color="summary.onBatteryCount > 0 ? 'warning' : 'default'">
          {{ tr('plugin.ups-core.kpi.onBattery', '电池供电') }}: {{ summary.onBatteryCount }}
        </v-chip>
        <v-chip size="small" variant="tonal" :color="summary.alertCount > 0 ? 'error' : 'success'">
          {{ tr('plugin.ups-core.kpi.alerts', '告警') }}: {{ summary.alertCount }}
        </v-chip>
      </div>

      <v-skeleton-loader v-if="loading" type="list-item-two-line@2" />

      <v-alert v-else-if="errorMessage" type="error" variant="tonal" density="compact">
        {{ errorMessage }}
      </v-alert>

      <div
        v-else-if="abnormalDevices.length === 0"
        class="d-flex align-center justify-center flex-grow-1 text-medium-emphasis text-body-2 py-4"
      >
        <v-icon icon="mdi-check-circle-outline" color="success" size="18" class="mr-2" />
        {{ tr('plugin.ups-core.widget.emptyHealthy', '所有 UPS 供电正常') }}
      </div>

      <v-list v-else density="compact" class="pa-0 bg-transparent">
        <v-list-item
          v-for="item in abnormalDevices"
          :key="item.id"
          class="px-2 rounded mb-1 ups-widget-row"
          @click="openUpsPage"
        >
          <template #prepend>
            <span class="ups-dot mr-2" :class="`ups-dot--${statusTone(item.summaryStatus)}`" />
          </template>
          <v-list-item-title class="text-body-2 font-weight-medium">
            {{ item.name }}
          </v-list-item-title>
          <v-list-item-subtitle class="text-caption">
            {{ item.accessPoint || item.model || '-' }} · {{ statusLabel(item.summaryStatus) }}
          </v-list-item-subtitle>
          <template #append>
            <div class="text-right text-caption">
              <div>{{ item.batteryCharge ?? '--' }}%</div>
              <div class="text-medium-emphasis">{{ item.upsLoad ?? '--' }}%</div>
            </div>
          </template>
        </v-list-item>
      </v-list>
    </v-card-text>
  </v-card>
</template>

<script>
const ABNORMAL_STATUSES = new Set([
  'on_battery',
  'alarm',
  'critical',
  'warning',
  'fsd',
  'stale',
  'lost',
])

export default {
  name: 'UpsDashboardWidget',
  inject: ['httpClient'],
  props: {
    apiBase: { type: String, default: '' },
  },
  data() {
    return {
      loading: false,
      errorMessage: '',
      summary: { total: 0, onBatteryCount: 0, alertCount: 0, affectedNodeCount: 0 },
      abnormalDevices: [],
    }
  },
  mounted() {
    this.loadWidget()
  },
  methods: {
    tr(key, fallback) {
      if (typeof this.$te === 'function' && this.$te(key)) {
        return this.$t(key)
      }
      return fallback
    },
    payloadOf(response) {
      return response?.data ?? response
    },
    statusTone(status) {
      if (status === 'critical' || status === 'fsd' || status === 'lost') return 'error'
      if (status === 'on_battery' || status === 'alarm' || status === 'warning' || status === 'stale') return 'warning'
      if (status === 'online' || status === 'charging') return 'success'
      return 'neutral'
    },
    statusLabel(status) {
      return this.tr(`plugin.ups-core.status.${status}`, status || 'unknown')
    },
    openUpsPage() {
      if (this.$router && typeof this.$router.push === 'function') {
        this.$router.push('/plugins/ups-core/page')
      }
    },
    async loadWidget() {
      if (!this.httpClient || typeof this.httpClient.get !== 'function' || !this.apiBase) {
        return
      }
      this.loading = true
      this.errorMessage = ''
      try {
        const resp = await this.httpClient.get(`${this.apiBase}/devices`, {
          params: { page: 1, pageSize: 50 },
        })
        const payload = this.payloadOf(resp) || {}
        this.summary = payload.summary || { total: 0, onBatteryCount: 0, alertCount: 0, affectedNodeCount: 0 }
        const items = Array.isArray(payload.items) ? payload.items : []
        this.abnormalDevices = items.filter((item) => ABNORMAL_STATUSES.has(item.summaryStatus)).slice(0, 6)
      } catch (err) {
        this.errorMessage = err?.message || '加载失败'
      } finally {
        this.loading = false
      }
    },
  },
}
</script>

<style scoped>
.ups-widget-row {
  cursor: pointer;
  border: 1px solid rgba(var(--v-theme-on-surface), 0.08);
}

.ups-dot {
  display: inline-block;
  width: 9px;
  height: 9px;
  border-radius: 50%;
}

.ups-dot--success {
  background-color: rgb(var(--v-theme-success));
}

.ups-dot--warning {
  background-color: rgb(var(--v-theme-warning));
}

.ups-dot--error {
  background-color: rgb(var(--v-theme-error));
}

.ups-dot--neutral {
  background-color: rgba(var(--v-theme-on-surface), 0.38);
}
</style>
