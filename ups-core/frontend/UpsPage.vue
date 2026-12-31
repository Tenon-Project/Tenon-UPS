<template>
  <div class="ups-page pa-4 d-flex flex-column ga-4">
    <!-- 顶部单行 KPI 汇总条 -->
    <v-card variant="outlined" class="ups-surface-card">
      <v-card-text class="py-3 px-4">
        <div class="d-flex flex-wrap align-center justify-space-between ga-4">
          <div class="d-flex flex-wrap align-center ga-6">
            <div class="ups-kpi-item">
              <div class="text-caption text-medium-emphasis">{{ tr('plugin.ups-core.kpi.total', 'UPS 总数') }}</div>
              <div class="text-h6 font-weight-bold">{{ summary.total }}</div>
            </div>
            <v-divider vertical class="d-none d-sm-flex" />
            <div class="ups-kpi-item">
              <div class="text-caption text-medium-emphasis">{{ tr('plugin.ups-core.kpi.onBattery', '电池供电') }}</div>
              <div class="text-h6 font-weight-bold" :class="summary.onBatteryCount > 0 ? 'text-warning' : ''">
                {{ summary.onBatteryCount }}
              </div>
            </div>
            <v-divider vertical class="d-none d-sm-flex" />
            <div class="ups-kpi-item">
              <div class="text-caption text-medium-emphasis">{{ tr('plugin.ups-core.kpi.alerts', '告警') }}</div>
              <div class="text-h6 font-weight-bold" :class="summary.alertCount > 0 ? 'text-error' : 'text-success'">
                {{ summary.alertCount }}
              </div>
            </div>
            <v-divider vertical class="d-none d-sm-flex" />
            <div class="ups-kpi-item">
              <div class="text-caption text-medium-emphasis">{{ tr('plugin.ups-core.kpi.affectedNodes', '受影响节点') }}</div>
              <div class="text-h6 font-weight-bold" :class="summary.affectedNodeCount > 0 ? 'text-error' : ''">
                {{ summary.affectedNodeCount }}
              </div>
            </div>
          </div>

          <!-- 顶部视图切换：列表 / 拓扑 / 策略 -->
          <div class="d-flex flex-wrap align-center ga-2">
            <v-btn-toggle v-model="viewMode" mandatory density="compact" variant="outlined" divided>
              <v-btn
                value="list"
                size="small"
                prepend-icon="mdi-format-list-bulleted"
                class="ups-view-list-btn"
                @click="viewMode = 'list'"
              >
                {{ tr('plugin.ups-core.view.list', '列表') }}
              </v-btn>
              <v-btn
                value="topology"
                size="small"
                prepend-icon="mdi-sitemap-outline"
                class="ups-view-topology-btn"
                @click="viewMode = 'topology'"
              >
                {{ tr('plugin.ups-core.view.topology', '拓扑') }}
              </v-btn>
              <v-btn
                value="policy"
                size="small"
                prepend-icon="mdi-shield-lock-outline"
                class="ups-view-policy-btn"
                @click="viewMode = 'policy'"
              >
                {{ tr('plugin.ups-core.view.policy', '策略') }}
              </v-btn>
              <v-btn value="recovery" size="small" prepend-icon="mdi-power" @click="viewMode = 'recovery'">{{ tr('plugin.ups-core.recovery.title', '来电恢复') }}</v-btn>
            </v-btn-toggle>
            <v-btn
              size="small"
              variant="text"
              prepend-icon="mdi-refresh"
              :loading="loading"
              @click="refreshActiveView"
            >
              {{ tr('plugin.ups-core.actions.refresh', '刷新') }}
            </v-btn>
            <v-btn
              v-if="canOperate"
              size="small"
              variant="outlined"
              color="primary"
              prepend-icon="mdi-radar"
              class="ups-discover-btn"
              @click="openDiscoverDialog"
            >
              {{ tr('plugin.ups-core.actions.autoDiscover', '自动发现') }}
            </v-btn>
            <v-btn
              v-if="canOperate"
              size="small"
              color="primary"
              prepend-icon="mdi-plus"
              @click="openCreateDialog"
            >
              {{ tr('plugin.ups-core.actions.addUps', '添加 UPS') }}
            </v-btn>
          </div>
        </div>
      </v-card-text>
    </v-card>

    <!-- 供电拓扑视图 -->
    <UpsTopologyView
      v-if="viewMode === 'topology'"
      ref="topologyView"
      :api-base="apiBase"
      :can-policy="canPolicy"
      :visible-nodes="nodes"
      @notify="notify"
      @changed="reloadDevices"
    />

    <UpsRecoveryView v-else-if="viewMode === 'recovery'" ref="recoveryView" :api-base="apiBase" :visible-nodes="nodes" :can-policy="canPolicy" />

    <!-- 自动保护策略视图 -->
    <UpsPolicyView
      v-else-if="viewMode === 'policy'"
      ref="policyView"
      :api-base="apiBase"
      :can-policy="canPolicy"
      :ups-options="devices"
      @notify="notify"
    />

    <!-- 列表主视图 -->
    <template v-else>
      <v-card variant="outlined" class="ups-surface-card">
        <v-card-text class="pb-2">
          <v-row dense align="center">
            <v-col cols="12" sm="4">
              <v-text-field
                v-model="filters.keyword"
                :label="tr('plugin.ups-core.filters.keyword', '搜索 UPS 名称')"
                density="compact"
                variant="outlined"
                hide-details
                clearable
                prepend-inner-icon="mdi-magnify"
                @keyup.enter="reloadDevices"
                @click:clear="onFilterReset('keyword')"
              />
            </v-col>
            <v-col cols="6" sm="3">
              <v-select
                v-model="filters.status"
                :label="tr('plugin.ups-core.filters.status', '运行状态')"
                :items="statusFilterOptions"
                item-title="title"
                item-value="value"
                density="compact"
                variant="outlined"
                hide-details
                clearable
                @update:model-value="reloadDevices"
              />
            </v-col>
            <v-col cols="6" sm="3">
              <v-select
                v-model="filters.accessMode"
                :label="tr('plugin.ups-core.filters.accessMode', '接入方式')"
                :items="accessModeOptions"
                item-title="title"
                item-value="value"
                density="compact"
                variant="outlined"
                hide-details
                clearable
                @update:model-value="reloadDevices"
              />
            </v-col>
          </v-row>
        </v-card-text>

        <v-alert v-if="errorMessage" type="error" variant="tonal" class="mx-4 mb-2" density="compact">
          {{ errorMessage }}
        </v-alert>

        <v-skeleton-loader v-if="loading && !devices.length" type="table-row@4" class="px-4 pb-4" />

        <v-table v-else density="comfortable" hover class="ups-device-table sm-list-table--page">
          <thead>
            <tr>
              <th>{{ tr('plugin.ups-core.table.status', '状态') }}</th>
              <th>{{ tr('plugin.ups-core.table.nameModel', '名称 / 型号') }}</th>
              <th>{{ tr('plugin.ups-core.table.accessPoint', '接入点') }}</th>
              <th>{{ tr('plugin.ups-core.table.powerSource', '供电来源') }}</th>
              <th>{{ tr('plugin.ups-core.table.charge', '电量') }}</th>
              <th>{{ tr('plugin.ups-core.table.load', '负载') }}</th>
              <th>{{ tr('plugin.ups-core.table.runtime', '续航') }}</th>
              <th>{{ tr('plugin.ups-core.table.temperature', '温度') }}</th>
              <th>{{ tr('plugin.ups-core.table.healthScore', '健康分') }}</th>
              <th>{{ tr('plugin.ups-core.table.nodesCount', '供电节点') }}</th>
              <th class="text-right">{{ tr('plugin.ups-core.table.actions', '操作') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-if="!devices.length">
              <td colspan="11" class="text-center py-8 text-medium-emphasis">
                <StateIllustration :name="hasDeviceFilters ? 'no-search-results' : 'no-ups'" :width="116" />
                {{ hasDeviceFilters ? tr('common.feedback.noRelatedData', '没有匹配的 UPS 设备') : '暂无 UPS 设备，请点击右上角「添加 UPS」接入设备' }}
              </td>
            </tr>
            <tr
              v-for="item in devices"
              :key="item.id"
              class="ups-table-row"
              @click="openDetailDrawer(item)"
            >
              <td>
                <div class="d-flex align-center ga-2">
                  <span class="ups-dot" :class="`ups-dot--${statusTone(item.summaryStatus)}`" />
                  <span class="text-body-2">{{ statusLabel(item.summaryStatus) }}</span>
                </div>
              </td>
              <td>
                <div class="font-weight-medium">{{ item.name }}</div>
                <div class="text-caption text-medium-emphasis">
                  {{ [item.mfr, item.model].filter(Boolean).join(' ') || item.vendorId || '-' }}
                </div>
              </td>
              <td>
                <div class="text-body-2">{{ item.accessPoint || '-' }}</div>
                <div class="text-caption text-medium-emphasis">{{ item.connectionState }}</div>
              </td>
              <td>
                <v-chip size="x-small" variant="tonal" :color="item.powerSource === 'battery' ? 'warning' : 'default'">
                  {{ powerSourceLabel(item.powerSource) }}
                </v-chip>
              </td>
              <td>
                <span v-if="item.batteryCharge !== null && item.batteryCharge !== undefined">
                  {{ Number(item.batteryCharge).toFixed(0) }}%
                </span>
                <span v-else class="text-medium-emphasis">--</span>
              </td>
              <td>
                <span v-if="item.upsLoad !== null && item.upsLoad !== undefined">
                  {{ Number(item.upsLoad).toFixed(0) }}%
                </span>
                <span v-else class="text-medium-emphasis">--</span>
              </td>
              <td>{{ formatRuntime(item.batteryRuntimeSeconds) }}</td>
              <td>
                <span v-if="item.upsTemperature !== null && item.upsTemperature !== undefined">
                  {{ Number(item.upsTemperature).toFixed(1) }}°C
                </span>
                <span v-else class="text-medium-emphasis">--</span>
              </td>
              <td>
                <v-chip size="x-small" variant="tonal" :color="healthColor(item.healthScore)">
                  {{ item.healthScore }}
                </v-chip>
              </td>
              <td>{{ item.suppliedNodeCount ?? 0 }}</td>
              <td class="text-right ups-device-table__actions" @click.stop>
                <v-btn v-if="canOperate" :aria-label="`编辑 ${item.name}`" icon="mdi-pencil-outline" size="x-small" variant="text" @click="openEditDialog(item)" />
                <v-btn v-if="canOperate" :aria-label="`刷新 ${item.name} 能力`" icon="mdi-refresh-circle" size="x-small" variant="text" @click="refreshCapabilities(item.id)" />
                <v-btn v-if="canOperate" :aria-label="`删除 ${item.name}`" icon="mdi-delete-outline" size="x-small" variant="text" color="error" @click="askDelete(item)" />
              </td>
            </tr>
          </tbody>
        </v-table>
      </v-card>
    </template>

    <!-- 右侧详情抽屉：平铺分区，不嵌套标签页 -->
    <v-navigation-drawer
      v-model="drawer.open"
      location="right"
      temporary
      width="560"
      class="ups-detail-drawer"
    >
      <div v-if="drawer.loading" class="pa-4">
        <v-skeleton-loader type="article@3" />
      </div>

      <div v-else-if="drawer.detail" class="pa-4 d-flex flex-column ga-5">
        <!-- 顶部标题栏 -->
        <div class="d-flex align-start justify-space-between ga-2">
          <div>
            <div class="d-flex align-center ga-2">
              <span class="ups-dot" :class="`ups-dot--${statusTone(drawer.detail.summaryStatus)}`" />
              <span class="text-h6 font-weight-bold">{{ drawer.detail.name }}</span>
              <v-chip size="x-small" variant="tonal" :color="statusTone(drawer.detail.summaryStatus)">
                {{ statusLabel(drawer.detail.summaryStatus) }}
              </v-chip>
            </div>
            <div class="text-caption text-medium-emphasis mt-1">
              {{ [drawer.detail.mfr, drawer.detail.model, drawer.detail.serial].filter(Boolean).join(' · ') || drawer.detail.accessPoint }}
            </div>
            <div v-if="drawer.detail.rawStatus" class="text-caption mt-1">
              {{ tr('plugin.ups-core.drawer.rawStatus', 'NUT 原始状态') }}: <code>{{ drawer.detail.rawStatus }}</code>
            </div>
          </div>
          <div class="d-flex ga-1">
            <v-btn v-if="canOperate" size="x-small" variant="tonal" @click="openEditDialog(drawer.detail)">
              {{ tr('plugin.ups-core.actions.edit', '编辑') }}
            </v-btn>
            <v-btn icon="mdi-close" size="x-small" variant="text" @click="drawer.open = false" />
          </div>
        </div>

        <v-divider />

        <!-- 分区 1：实时数值 -->
        <section>
          <div class="text-subtitle-2 font-weight-bold mb-2">
            {{ tr('plugin.ups-core.drawer.liveMetrics', '实时数值') }}
          </div>
          <v-row dense>
            <v-col cols="4" v-for="metric in liveMetricCards" :key="metric.label">
              <v-card variant="tonal" class="pa-2">
                <div class="text-caption text-medium-emphasis">{{ metric.label }}</div>
                <div class="text-body-1 font-weight-medium">{{ metric.value }}</div>
              </v-card>
            </v-col>
          </v-row>
        </section>

        <v-divider />

        <!-- 分区 2：24h 趋势 -->
        <section>
          <div class="text-subtitle-2 font-weight-bold mb-2">
            {{ tr('plugin.ups-core.drawer.trends24h', '24 小时趋势') }}
          </div>
          <PluginChart
            :option="trendChartOption"
            :loading="drawer.trendLoading"
            :empty="drawer.trendEmpty"
            :empty-text="tr('plugin.ups-core.drawer.noTrendData', '暂无 24 小时历史采样数据')"
            :height="220"
          />
        </section>

        <v-divider />

        <UpsHealthPanel :key="drawer.detail.id" :api-base="apiBase" :ups-id="drawer.detail.id" :can-operate="canOperate" :can-control="canControl" />

        <!-- 分区 3：能力内控制操作 -->
        <section v-if="canControl">
          <div class="d-flex align-center justify-space-between mb-2">
            <div class="text-subtitle-2 font-weight-bold">
              {{ tr('plugin.ups-core.drawer.capabilities', '能力内控制操作') }}
            </div>
            <v-btn
              size="x-small"
              variant="text"
              prepend-icon="mdi-refresh"
              v-if="canOperate"
              :loading="drawer.refreshingCaps"
              @click="refreshCapabilities(drawer.detail.id)"
            >
              {{ tr('plugin.ups-core.actions.refreshCapabilities', '刷新能力') }}
            </v-btn>
          </div>
          <div v-if="canControl && drawerCommands.length" class="d-flex flex-wrap ga-2">
            <v-btn
              v-for="cmd in drawerCommands"
              :key="cmd"
              size="small"
              variant="tonal"
              color="warning"
              @click="askExecuteCommand(cmd)"
            >
              {{ cmd }}
            </v-btn>
          </div>
          <div v-else class="text-caption text-medium-emphasis">
            {{ tr('plugin.ups-core.drawer.noCapabilities', '尚未探测到可用瞬间控制指令，请点击刷新能力') }}
          </div>
          <v-list v-if="canControl && drawer.commands.length" density="compact" aria-label="控制记录">
            <v-list-item v-for="record in drawer.commands" :key="record.id" :title="record.command" :subtitle="({pending: '等待审批', scheduled: '等待执行', running: '执行中', succeeded: '已完成', failed: '执行失败'})[record.state] || record.state" />
          </v-list>
        </section>

        <v-divider />

        <!-- 分区 4：关联供电节点 -->
        <section>
          <div class="text-subtitle-2 font-weight-bold mb-2">
            {{ tr('plugin.ups-core.drawer.associatedNodes', '关联供电节点') }}
          </div>
          <v-list v-if="drawer.detail.associatedNodes && drawer.detail.associatedNodes.length" density="compact" class="pa-0 bg-transparent">
            <v-list-item
              v-for="node in drawer.detail.associatedNodes"
              :key="node.feedId"
              class="px-2 rounded ups-list-border mb-1"
            >
              <v-list-item-title class="text-body-2">{{ node.nodeName }}</v-list-item-title>
              <v-list-item-subtitle class="text-caption">
                {{ node.psuSlot }} · 权重 {{ node.weight }}
              </v-list-item-subtitle>
              <template #append>
                <v-chip size="x-small" variant="tonal">{{ node.nodeStatus }}</v-chip>
              </template>
            </v-list-item>
          </v-list>
          <div v-else class="text-caption text-medium-emphasis">
            {{ tr('plugin.ups-core.drawer.noNodes', '暂未配置受此 UPS 供电的节点') }}
          </div>
        </section>

        <v-divider />

        <!-- 分区 5：最近告警事件 -->
        <section>
          <div class="text-subtitle-2 font-weight-bold mb-2">
            {{ tr('plugin.ups-core.drawer.recentEvents', '最近告警事件') }}
          </div>
          <v-list v-if="drawer.detail.recentEvents && drawer.detail.recentEvents.length" density="compact" class="pa-0 bg-transparent">
            <v-list-item
              v-for="evt in drawer.detail.recentEvents"
              :key="evt.id"
              class="px-2 rounded ups-list-border mb-1"
            >
              <v-list-item-title class="text-body-2 d-flex align-center ga-2">
                <v-chip size="x-small" variant="tonal" :color="severityColor(evt.severity)">
                  {{ evt.severity }}
                </v-chip>
                <span>{{ evt.title }}</span>
              </v-list-item-title>
              <v-list-item-subtitle class="text-caption">
                {{ evt.message }} · {{ formatDateTime(evt.occurredAt, '') }}
              </v-list-item-subtitle>
              <template #append>
                <v-btn
                  v-if="canOperate && !evt.acknowledged"
                  size="x-small"
                  variant="text"
                  color="primary"
                  @click="ackEvent(evt)"
                >
                  {{ tr('plugin.ups-core.actions.ack', '确认') }}
                </v-btn>
                <v-icon v-else-if="evt.acknowledged" icon="mdi-check" size="16" color="success" />
              </template>
            </v-list-item>
          </v-list>
          <div v-else class="text-caption text-medium-emphasis">
            {{ tr('plugin.ups-core.drawer.noEvents', '暂无关联事件') }}
          </div>
        </section>
      </div>
    </v-navigation-drawer>

    <!-- 自动发现 UPS 单弹窗 -->
    <v-dialog v-model="discoverDialog.open" max-width="760">
      <v-card class="ups-discover-dialog">
        <v-card-title>{{ tr('plugin.ups-core.discover.title', '自动发现 UPS 设备') }}</v-card-title>
        <v-card-text>
          <v-row dense align="center" class="mb-2">
            <v-col cols="12" sm="4">
              <v-select
                v-model="discoverDialog.accessMode"
                :label="tr('plugin.ups-core.dialog.accessMode', '接入方式')"
                :items="accessModeOptions"
                item-title="title"
                item-value="value"
                density="compact"
                variant="outlined"
                hide-details
              />
            </v-col>
            <v-col v-if="discoverDialog.accessMode === 'node'" cols="12" sm="4">
              <v-select
                v-model="discoverDialog.nodeUuid"
                :label="tr('plugin.ups-core.dialog.nodeUuid', '所属节点')"
                :items="nodes"
                item-title="name"
                item-value="nodeUuid"
                density="compact"
                variant="outlined"
                hide-details
              />
            </v-col>
            <v-col v-else-if="discoverDialog.accessMode === 'network'" cols="12" sm="4">
              <v-text-field
                v-model="discoverDialog.scanTargetsText"
                :label="tr('plugin.ups-core.discover.scanTargets', 'SNMP 网段或 IP（逗号分隔）')"
                :placeholder="tr('plugin.ups-core.discover.scanTargetsPlaceholder', '例如 192.168.1.0/24, 192.168.1.50')"
                density="compact"
                variant="outlined"
                hide-details
              />
            </v-col>
            <v-col cols="6" sm="2">
              <v-text-field
                v-model.number="discoverDialog.timeoutSeconds"
                type="number"
                min="1"
                max="60"
                :label="tr('plugin.ups-core.discover.timeout', '超时（秒）')"
                density="compact"
                variant="outlined"
                hide-details
              />
            </v-col>
            <v-col cols="6" sm="2" class="d-flex justify-end">
              <v-btn
                color="primary"
                block
                class="ups-start-discover-btn"
                :loading="discoverDialog.scanning"
                @click="runDiscover"
              >
                {{ tr('plugin.ups-core.discover.startScan', '开始扫描') }}
              </v-btn>
            </v-col>
          </v-row>

          <v-alert
            v-if="discoverDialog.pendingRequestIds.length"
            type="info"
            variant="tonal"
            density="compact"
            class="mb-3"
          >
            <div class="d-flex align-center justify-space-between ga-2">
              <span>{{ tr('plugin.ups-core.discover.scanningNode', '正在扫描设备，请稍候…') }}</span>
              <v-btn size="x-small" variant="text" @click="pollPendingDiscoveryNow">
                {{ tr('plugin.ups-core.actions.refresh', '刷新') }}
              </v-btn>
            </div>
          </v-alert>

          <v-alert
            v-for="(err, idx) in discoverDialog.errors"
            :key="idx"
            type="warning"
            variant="tonal"
            density="compact"
            class="mb-2"
          >
            {{ err.driver_kind ? `[${err.driver_kind}] ` : '' }}{{ err.error_message || err.error_code }}
          </v-alert>

          <v-table density="compact" class="ups-discover-table">
            <thead>
              <tr>
                <th>{{ tr('plugin.ups-core.discover.vendorModel', '厂商 / 型号') }}</th>
                <th>{{ tr('plugin.ups-core.discover.driverPort', '驱动 / 端口') }}</th>
                <th>{{ tr('plugin.ups-core.discover.serial', '序列号') }}</th>
                <th class="text-right">{{ tr('plugin.ups-core.table.actions', '操作') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-if="!discoverDialog.results.length && !discoverDialog.errors.length && !discoverDialog.scanning">
                <td colspan="4" class="text-center py-6 text-medium-emphasis">
                  {{
                    discoverDialog.hasScanned
                      ? tr('plugin.ups-core.discover.emptyResult', '未发现可用 UPS 设备')
                      : tr('plugin.ups-core.discover.promptHint', '请选择接入方式并点击「开始扫描」')
                  }}
                </td>
              </tr>
              <tr v-for="(dev, idx) in discoverDialog.results" :key="`${dev.driver}-${dev.port}-${idx}`" class="ups-discover-row">
                <td>
                  <div class="font-weight-medium">
                    {{ [dev.mfr, dev.model].filter(Boolean).join(' ') || dev.ups_name || '-' }}
                  </div>
                  <v-chip v-if="dev.matched_vendor_name || dev.matched_vendor_id" size="x-small" variant="tonal" color="primary" class="mt-1">
                    {{ dev.matched_vendor_name || dev.matched_vendor_id }}
                  </v-chip>
                </td>
                <td>
                  <div><code>{{ dev.driver }}</code></div>
                  <div class="text-caption text-medium-emphasis">{{ dev.port }}</div>
                </td>
                <td>{{ dev.serial || '-' }}</td>
                <td class="text-right">
                  <v-btn
                    size="x-small"
                    variant="tonal"
                    color="primary"
                    class="ups-fill-discovered-btn"
                    @click="fillFormFromDiscovery(dev)"
                  >
                    {{ tr('plugin.ups-core.discover.fillForm', '填入添加表单') }}
                  </v-btn>
                </td>
              </tr>
            </tbody>
          </v-table>
        </v-card-text>
        <v-card-actions>
          <v-spacer />
          <v-btn variant="text" @click="closeDiscoverDialog">
            {{ tr('plugin.ups-core.actions.close', '关闭') }}
          </v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>

    <!-- 手动添加 / 编辑 UPS 对话框 -->
    <v-dialog v-model="formDialog.open" max-width="680" persistent>
      <v-card>
        <v-card-title>
          {{ formDialog.editingId ? tr('plugin.ups-core.dialog.editTitle', '编辑 UPS 设备') : tr('plugin.ups-core.dialog.createTitle', '添加 UPS 设备') }}
        </v-card-title>
        <v-card-text>
          <v-form ref="upsForm">
            <v-row dense>
              <v-col cols="12" sm="6">
                <v-text-field
                  v-model="formDialog.name"
                  :label="tr('plugin.ups-core.dialog.name', '设备名称')"
                  :rules="[v => !!String(v || '').trim() || '必填']"
                  density="compact"
                  variant="outlined"
                />
              </v-col>
              <v-col cols="12" sm="6">
                <v-combobox
                  v-model="formDialog.location"
                  hide-details
                  :items="[...new Set([...devices.map(device => device.location).filter(Boolean), '机房', '配电间', '机柜', '办公室'])]"
                  :return-object="false"
                  :label="tr('plugin.ups-core.dialog.location', '安装位置')"
                  density="compact"
                  variant="outlined"
                />
              </v-col>
              <v-col cols="12" sm="4">
                <v-combobox
                  v-model="formDialog.mfr"
                  hide-details
                  :items="vendorOptions"
                  :return-object="false"
                  @update:model-value="formDialog.vendorId = ''; formDialog.matchLabel = ''"
                  :label="tr('plugin.ups-core.dialog.mfr', '制造商 (MFR)')"
                  density="compact"
                  variant="outlined"
                />
              </v-col>
              <v-col cols="12" sm="4">
                <v-text-field
                  v-model="formDialog.model"
                  hide-details
                  @update:model-value="formDialog.vendorId = ''; formDialog.matchLabel = ''"
                  :label="tr('plugin.ups-core.dialog.model', '型号')"
                  density="compact"
                  variant="outlined"
                />
              </v-col>
              <v-col cols="12" sm="4" class="d-flex align-center">
                <v-btn
                  height="40"
                  variant="tonal"
                  color="primary"
                  block
                  :loading="formDialog.matching"
                  @click="runVendorMatch"
                >
                  {{ tr('plugin.ups-core.actions.vendorMatch', '智能匹配厂商') }}
                </v-btn>
              </v-col>

              <v-col v-if="formDialog.matchLabel" cols="12" role="status" class="py-0">
                {{ formDialog.matchLabel }}
              </v-col>
              <v-col cols="12" sm="6">
                <v-select
                  v-model="formDialog.accessMode"
                  :label="tr('plugin.ups-core.dialog.accessMode', '接入方式')"
                  :items="accessModeOptions"
                  item-title="title"
                  item-value="value"
                  density="compact"
                  variant="outlined"
                />
              </v-col>
              <v-col v-if="formDialog.accessMode === 'node'" cols="12" sm="6">
                <v-select
                  v-model="formDialog.nodeUuid"
                  :label="tr('plugin.ups-core.dialog.nodeUuid', '所属节点')"
                  :items="nodes"
                  item-title="name"
                  item-value="nodeUuid"
                  density="compact"
                  variant="outlined"
                />
              </v-col>
              <v-col cols="12" sm="6">
                <v-select
                  v-model="formDialog.driver"
                  :label="tr('plugin.ups-core.dialog.driver', 'NUT 驱动')"
                  :items="driverOptions"
                  density="compact"
                  variant="outlined"
                />
              </v-col>
              <v-col cols="12" sm="6">
                <v-text-field
                  v-model="formDialog.port"
                  :label="tr('plugin.ups-core.dialog.port', '端口 / IP 地址')"
                  :placeholder="formDialog.accessMode === 'network' ? '192.168.1.50' : 'auto'"
                  density="compact"
                  variant="outlined"
                />
              </v-col>
              <v-col cols="12" sm="6">
                <v-text-field
                  v-model.number="formDialog.pollInterval"
                  type="number"
                  :label="tr('plugin.ups-core.dialog.pollInterval', '采集周期（秒）')"
                  density="compact"
                  variant="outlined"
                />
              </v-col>

              <!-- SNMP 凭据与版本设置 -->
              <template v-if="isSnmpMode">
                <v-col cols="12" sm="6">
                  <v-select
                    v-model="formDialog.snmpVersion"
                    :label="tr('plugin.ups-core.dialog.snmpVersion', 'SNMP 版本')"
                    :items="['v1', 'v2c', 'v3']"
                    density="compact"
                    variant="outlined"
                  />
                </v-col>
                <v-col v-if="formDialog.snmpVersion !== 'v3'" cols="12" sm="6">
                  <v-text-field
                    v-model="formDialog.community"
                    type="password"
                    :label="tr('plugin.ups-core.dialog.community', 'Community 团体字')"
                    density="compact"
                    variant="outlined"
                  />
                </v-col>
                <template v-else>
                  <v-col cols="12" sm="6">
                    <v-select
                      v-model="formDialog.secLevel"
                      :label="tr('plugin.ups-core.dialog.secLevel', 'SNMPv3 安全级别')"
                      :items="['noAuthNoPriv', 'authNoPriv', 'authPriv']"
                      density="compact"
                      variant="outlined"
                    />
                  </v-col>
                  <v-col cols="12" sm="6">
                    <v-text-field
                      v-model="formDialog.secName"
                      :label="tr('plugin.ups-core.dialog.secName', 'SNMPv3 用户名')"
                      density="compact"
                      variant="outlined"
                    />
                  </v-col>
                  <v-col v-if="formDialog.secLevel !== 'noAuthNoPriv'" cols="12" sm="6">
                    <v-select
                      v-model="formDialog.authProtocol"
                      :label="tr('plugin.ups-core.dialog.authProtocol', '认证算法')"
                      :items="['SHA', 'SHA256', 'MD5']"
                      density="compact"
                      variant="outlined"
                    />
                  </v-col>
                  <v-col v-if="formDialog.secLevel !== 'noAuthNoPriv'" cols="12" sm="6">
                    <v-text-field
                      v-model="formDialog.authPassword"
                      type="password"
                      :label="tr('plugin.ups-core.dialog.authPassword', '认证密钥')"
                      density="compact"
                      variant="outlined"
                    />
                  </v-col>
                  <v-col v-if="formDialog.secLevel === 'authPriv'" cols="12" sm="6">
                    <v-select
                      v-model="formDialog.privProtocol"
                      :label="tr('plugin.ups-core.dialog.privProtocol', '加密算法')"
                      :items="['AES', 'AES192', 'AES256', 'DES']"
                      density="compact"
                      variant="outlined"
                    />
                  </v-col>
                  <v-col v-if="formDialog.secLevel === 'authPriv'" cols="12" sm="6">
                    <v-text-field
                      v-model="formDialog.privPassword"
                      type="password"
                      :label="tr('plugin.ups-core.dialog.privPassword', '加密密钥')"
                      density="compact"
                      variant="outlined"
                    />
                  </v-col>
                </template>
              </template>

              <v-col v-if="formDialog.hasExistingSecret" cols="12">
                <v-alert type="info" variant="tonal" density="compact">
                  {{ tr('plugin.ups-core.dialog.hasSecretHint', '当前已托管加密凭据；仅在需要轮换时填写。') }}
                </v-alert>
              </v-col>
            </v-row>
          </v-form>
        </v-card-text>
        <v-card-actions>
          <v-spacer />
          <v-btn variant="text" @click="formDialog.open = false">
            {{ tr('plugin.ups-core.actions.cancel', '取消') }}
          </v-btn>
          <v-btn color="primary" :loading="formDialog.saving" @click="submitForm">
            {{ tr('plugin.ups-core.actions.save', '保存') }}
          </v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>

    <!-- 删除确认对话框 -->
    <v-dialog v-model="deleteDialog.open" max-width="440">
      <v-card>
        <v-card-title>{{ tr('plugin.ups-core.dialog.deleteTitle', '删除 UPS 设备') }}</v-card-title>
        <v-card-text>
          确定删除 UPS 设备「{{ deleteDialog.item?.name }}」及其接入配置和历史事件吗？
        </v-card-text>
        <v-card-actions>
          <v-spacer />
          <v-btn variant="text" @click="deleteDialog.open = false">
            {{ tr('plugin.ups-core.actions.cancel', '取消') }}
          </v-btn>
          <v-btn color="error" :loading="deleteDialog.saving" @click="confirmDelete">
            {{ tr('plugin.ups-core.actions.delete', '删除') }}
          </v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>

    <!-- 瞬间指令二次确认对话框 -->
    <v-dialog v-model="cmdDialog.open" max-width="440">
      <v-card>
        <v-card-title>{{ tr('plugin.ups-core.drawer.confirmCmdTitle', '确认执行控制指令') }}</v-card-title>
        <v-card-text>
          即将下发瞬间控制指令 <code>{{ cmdDialog.command }}</code>，请确认继续。
          <v-text-field v-model="cmdDialog.otpCode" label="二次验证码（已启用时必填）" autocomplete="one-time-code" class="mt-4" />
        </v-card-text>
        <v-card-actions>
          <v-spacer />
          <v-btn variant="text" @click="cmdDialog.open = false">
            {{ tr('plugin.ups-core.actions.cancel', '取消') }}
          </v-btn>
          <v-btn color="warning" :loading="cmdDialog.running" @click="confirmExecuteCommand">
            {{ tr('plugin.ups-core.actions.confirm', '确认执行') }}
          </v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>

    <v-snackbar v-model="snackbar.open" :color="snackbar.color" timeout="3000">
      {{ snackbar.message }}
    </v-snackbar>
  </div>
</template>

<script>
import { StateIllustration, PluginChart, buildLineOption } from '@tenon/plugin-ui'
import { formatBrowserDateTime } from './datetime.ts'
import UpsPolicyView from './UpsPolicyView.vue'
import UpsTopologyView from './UpsTopologyView.vue'
import UpsHealthPanel from './UpsHealthPanel.vue'
import UpsRecoveryView from './UpsRecoveryView.vue'

export default {
  name: 'UpsPage',
  components: { StateIllustration, PluginChart, UpsTopologyView, UpsPolicyView, UpsHealthPanel, UpsRecoveryView },
  inject: {
    httpClient: { default: null },
    pluginFrontendHost: { default: null },
  },
  props: {
    apiBase: { type: String, default: '' },
  },
  data() {
    return {
      viewMode: 'list',
      loading: false,
      errorMessage: '',
      devices: [],
      vendorOptions: [],
      nodes: [],
      summary: { total: 0, onBatteryCount: 0, alertCount: 0, affectedNodeCount: 0 },
      filters: {
        keyword: '',
        status: null,
        accessMode: null,
      },
      drawer: {
        open: false,
        loading: false,
        trendLoading: false,
        trendEmpty: true,
        refreshingCaps: false,
        detail: null,
        commands: [],
        trends: null,
      },
      discoverDialog: this.emptyDiscoverState(),
      formDialog: this.emptyFormState(),
      deleteDialog: { open: false, saving: false, item: null },
      cmdDialog: { open: false, running: false, command: '', otpCode: '', idempotencyKey: '' },
      snackbar: { open: false, message: '', color: 'success' },
      eventSource: null,
      streamTimer: null,
      streamReconnects: 0,
      discoverTimer: null,
      discoverAbortController: null,
    }
  },
  watch: {
    'discoverDialog.open'(isOpen) {
      if (!isOpen) {
        this.cancelDiscoveryPoll()
      }
    },
  },
  computed: {
    canOperate() {
      if (this.pluginFrontendHost && typeof this.pluginFrontendHost.hasPermission === 'function') {
        return Boolean(this.pluginFrontendHost.hasPermission('plugin.ups-core.operate'))
      }
      return false
    },
    canPolicy() {
      if (this.pluginFrontendHost && typeof this.pluginFrontendHost.hasPermission === 'function') {
        return Boolean(this.pluginFrontendHost.hasPermission('plugin.ups-core.policy'))
      }
      return false
    },
    canControl() {
      return Boolean(this.pluginFrontendHost?.hasPermission?.('plugin.ups-core.control'))
    },
    hasDeviceFilters() {
      return Boolean(this.filters.keyword?.trim() || this.filters.status || this.filters.accessMode)
    },
    statusFilterOptions() {
      return [
        { title: this.statusLabel('online'), value: 'online' },
        { title: this.statusLabel('charging'), value: 'charging' },
        { title: this.statusLabel('on_battery'), value: 'on_battery' },
        { title: this.statusLabel('alarm'), value: 'alarm' },
        { title: this.statusLabel('critical'), value: 'critical' },
        { title: this.statusLabel('stale'), value: 'stale' },
        { title: this.statusLabel('lost'), value: 'lost' },
      ]
    },
    accessModeOptions() {
      return [
        { title: this.tr('plugin.ups-core.accessMode.host', '主机直连 (USB/串口)'), value: 'host' },
        { title: this.tr('plugin.ups-core.accessMode.node', '节点直连 (USB/串口)'), value: 'node' },
        { title: this.tr('plugin.ups-core.accessMode.network', '网络 SNMP'), value: 'network' },
      ]
    },
    driverOptions() {
      const base = [
        'usbhid-ups',
        'apcsmart',
        'snmp-ups',
        'huawei-ups2000',
        'nutdrv_qx',
        'blazer_usb',
        'blazer_ser',
        'bcmxcp',
        'bcmxcp_usb',
        'riello_usb',
        'riello_ser',
        'dummy-ups',
      ]
      const current = String(this.formDialog?.driver || '').trim()
      if (current && !base.includes(current)) {
        return [current, ...base]
      }
      return base
    },
    isSnmpMode() {
      return this.formDialog.accessMode === 'network' || this.formDialog.driver === 'snmp-ups'
    },
    drawerCommands() {
      return (this.drawer.detail?.capability?.instcmds || []).filter(command => !command.startsWith('test.') && !command.startsWith('calibrate.'))
    },
    liveMetricCards() {
      const d = this.drawer.detail
      if (!d) return []
      return [
        {
          label: this.tr('plugin.ups-core.table.charge', '电量'),
          value: d.batteryCharge != null ? `${Number(d.batteryCharge).toFixed(0)}%` : '--',
        },
        {
          label: this.tr('plugin.ups-core.table.load', '负载'),
          value: d.upsLoad != null ? `${Number(d.upsLoad).toFixed(0)}%` : '--',
        },
        {
          label: this.tr('plugin.ups-core.table.runtime', '续航'),
          value: this.formatRuntime(d.batteryRuntimeSeconds),
        },
        {
          label: this.tr('plugin.ups-core.table.temperature', '温度'),
          value: d.upsTemperature != null ? `${Number(d.upsTemperature).toFixed(1)}°C` : '--',
        },
        {
          label: this.tr('plugin.ups-core.drawer.inputVoltage', '输入电压'),
          value: d.inputVoltage != null ? `${Number(d.inputVoltage).toFixed(1)} V` : '--',
        },
        {
          label: this.tr('plugin.ups-core.drawer.outputVoltage', '输出电压'),
          value: d.outputVoltage != null ? `${Number(d.outputVoltage).toFixed(1)} V` : '--',
        },
        {
          label: this.tr('plugin.ups-core.drawer.realPower', '有功功率'),
          value: d.realPowerWatts != null ? `${Number(d.realPowerWatts).toFixed(0)} W` : '--',
        },
        {
          label: this.tr('plugin.ups-core.table.healthScore', '健康分'),
          value: `${d.healthScore ?? 100}`,
        },
        {
          label: this.tr('plugin.ups-core.drawer.lastSeen', '最后采样'),
          value: this.formatDateTime(d.lastSeenAt, '--'),
        },
      ]
    },
    trendChartOption() {
      const series = this.drawer.trends?.series || {}
      const charge = (series.battery_charge_pct || []).map((pt) => [Number(pt.ts), Number(pt.value)])
      const load = (series.ups_load_pct || []).map((pt) => [Number(pt.ts), Number(pt.value)])
      return buildLineOption({
        labels: [],
        xAxisType: 'time',
        // 配电量 / 负载都固定在 0-100，纵轴不留自适应余量，便于横向读数。
        min: 0,
        max: 100,
        valueFormatter: (value) => `${value}%`,
        showLegend: true,
        themeDriven: true,
        padding: { top: 16, right: 16, bottom: 36, left: 8 },
        series: [
          { label: this.tr('plugin.ups-core.table.charge', '电量'), data: charge },
          { label: this.tr('plugin.ups-core.table.load', '负载'), data: load },
        ],
      })
    },
  },
  mounted() {
    this.reloadDevices()
    this.loadNodes()
    this.loadVendors()
    this.connectStatusStream()
  },
  beforeUnmount() {
    this.closeStatusStream()
    this.cancelDiscoveryPoll()
  },
  methods: {
    formatDateTime(value, fallback = '--') {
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
      this.snackbar = { open: true, message, color }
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
    powerSourceLabel(source) {
      return this.tr(`plugin.ups-core.powerSource.${source}`, source || 'unknown')
    },
    healthColor(score) {
      if (score >= 85) return 'success'
      if (score >= 60) return 'warning'
      return 'error'
    },
    severityColor(sev) {
      if (sev === 'critical') return 'error'
      if (sev === 'warning') return 'warning'
      return 'info'
    },
    formatRuntime(seconds) {
      if (seconds == null || Number.isNaN(Number(seconds))) return '--'
      const total = Math.max(0, Math.floor(Number(seconds)))
      const mins = Math.floor(total / 60)
      const secs = total % 60
      if (mins >= 60) {
        const hrs = Math.floor(mins / 60)
        return `${hrs}h ${mins % 60}m`
      }
      return `${mins}m ${secs}s`
    },
    emptyDiscoverState() {
      return {
        open: false,
        scanning: false,
        hasScanned: false,
        accessMode: 'host',
        nodeUuid: '',
        scanTargetsText: '',
        timeoutSeconds: 40,
        results: [],
        pendingRequestIds: [],
        errors: [],
      }
    },
    emptyFormState() {
      return {
        open: false,
        saving: false,
        matching: false,
        editingId: null,
        version: 1,
        connectionVersion: 1,
        hasExistingSecret: false,
        name: '',
        location: '',
        description: '',
        vendorId: '',
        mfr: '',
        model: '',
        serial: '',
        accessMode: 'host',
        nodeUuid: '',
        driver: 'usbhid-ups',
        port: 'auto',
        pollInterval: 10,
        snmpVersion: 'v2c',
        community: '',
        secLevel: 'authPriv',
        secName: '',
        authProtocol: 'SHA',
        authPassword: '',
        privProtocol: 'AES',
        privPassword: '',
      }
    },
    onFilterReset(field) {
      this.filters[field] = field === 'keyword' ? '' : null
      this.reloadDevices()
    },
    async refreshActiveView() {
      await this.reloadDevices()
      if (this.viewMode === 'topology') {
        await this.$refs.topologyView?.loadTopology()
      } else if (this.viewMode === 'policy') {
        await this.$refs.policyView?.loadAll()
      } else if (this.viewMode === 'recovery') {
        await this.$refs.recoveryView?.load()
      }
    },
    async reloadDevices() {
      if (!this.apiBase) return
      this.loading = true
      this.errorMessage = ''
      try {
        const params = { page: 1, pageSize: 100 }
        if (this.filters.keyword) params.keyword = this.filters.keyword
        if (this.filters.status) params.status = this.filters.status
        if (this.filters.accessMode) params.accessMode = this.filters.accessMode
        const resp = await this.requireClient().get(`${this.apiBase}/devices`, { params })
        const payload = this.payloadOf(resp) || {}
        this.devices = Array.isArray(payload.items) ? payload.items : []
        this.summary = payload.summary || { total: 0, onBatteryCount: 0, alertCount: 0, affectedNodeCount: 0 }
      } catch (err) {
        this.errorMessage = err?.message || '加载 UPS 列表失败'
      } finally {
        this.loading = false
      }
    },
    async loadNodes() {
      if (!this.apiBase) return
      try {
        const resp = await this.requireClient().get(`${this.apiBase}/nodes`)
        const payload = this.payloadOf(resp) || {}
        this.nodes = Array.isArray(payload.items) ? payload.items : []
      } catch {
        this.nodes = []
      }
    },
    async openDetailDrawer(item) {
      this.drawer.open = true
      this.drawer.loading = true
      this.drawer.trendLoading = true
      this.drawer.trendEmpty = true
      try {
        const resp = await this.requireClient().get(`${this.apiBase}/devices/${item.id}`)
        this.drawer.detail = this.payloadOf(resp)
        if (this.canControl) {
          const commands = await this.requireClient().get(`${this.apiBase}/devices/${item.id}/commands`)
          this.drawer.commands = this.payloadOf(commands)?.items || []
        }
      } catch (err) {
        this.notify(err?.message || '加载详情失败', 'error')
      } finally {
        this.drawer.loading = false
      }
      this.loadTrends(item.id)
    },
    async loadTrends(upsId) {
      this.drawer.trendLoading = true
      try {
        const resp = await this.requireClient().get(`${this.apiBase}/devices/${upsId}/trends`, {
          params: { hours: 24 },
        })
        const payload = this.payloadOf(resp) || {}
        this.drawer.trends = payload
        const series = payload.series || {}
        const totalPoints = Object.values(series).reduce((sum, arr) => sum + (Array.isArray(arr) ? arr.length : 0), 0)
        this.drawer.trendEmpty = totalPoints === 0
      } catch {
        this.drawer.trendEmpty = true
      } finally {
        this.drawer.trendLoading = false
      }
    },
    async loadVendors() {
      try {
        const payload = this.payloadOf(await this.requireClient().get(`${this.apiBase}/vendors`))
        this.vendorOptions = (payload?.items || []).map(v => ({
          title: v.display_name_zh || v.display_name || v.vendor_id,
          value: v.display_name || v.vendor_id,
        }))
      } catch {
        this.notify('厂商列表加载失败，可手动填写制造商', 'warning')
      }
    },
    openCreateDialog() {
      this.formDialog = { ...this.emptyFormState(), open: true }
    },
    openDiscoverDialog() {
      this.cancelDiscoveryPoll()
      this.discoverDialog = { ...this.emptyDiscoverState(), open: true }
    },
    closeDiscoverDialog() {
      this.cancelDiscoveryPoll()
      this.discoverDialog.open = false
    },
    cancelDiscoveryPoll() {
      if (this.discoverTimer) {
        clearTimeout(this.discoverTimer)
        this.discoverTimer = null
      }
      if (this.discoverAbortController) {
        this.discoverAbortController.abort()
        this.discoverAbortController = null
      }
    },
    parseScanTargets(rawText) {
      return String(rawText || '')
        .split(/[\s,;]+/)
        .map((item) => item.trim())
        .filter(Boolean)
    },
    async runDiscover() {
      if (this.discoverDialog.accessMode === 'node' && !this.discoverDialog.nodeUuid) {
        this.notify(this.tr('plugin.ups-core.discover.nodeRequired', '节点模式请先选择目标节点'), 'warning')
        return
      }
      this.cancelDiscoveryPoll()
      const scanTargets =
        this.discoverDialog.accessMode === 'network'
          ? this.parseScanTargets(this.discoverDialog.scanTargetsText)
          : []
      const timeout = Math.min(60, Math.max(1, Number(this.discoverDialog.timeoutSeconds || 15)))
      this.discoverDialog.scanning = true
      this.discoverDialog.hasScanned = true
      this.discoverDialog.results = []
      this.discoverDialog.pendingRequestIds = []
      this.discoverDialog.errors = []
      try {
        const resp = await this.requireClient().post(`${this.apiBase}/discover`, {
          access_mode: this.discoverDialog.accessMode,
          node_uuid: this.discoverDialog.accessMode === 'node' ? this.discoverDialog.nodeUuid : '',
          scan_targets: scanTargets,
          timeout_seconds: timeout,
        })
        const payload = this.payloadOf(resp) || {}
        this.discoverDialog.results = Array.isArray(payload.items) ? payload.items : []
        this.discoverDialog.errors = Array.isArray(payload.errors) ? payload.errors : []
        const pendingIds = Array.isArray(payload.pending_request_ids) ? payload.pending_request_ids : []
        this.discoverDialog.pendingRequestIds = pendingIds
        if (pendingIds.length > 0) {
          this.scheduleDiscoveryBackoffCheck(0)
        } else {
          this.discoverDialog.scanning = false
        }
      } catch (err) {
        this.discoverDialog.scanning = false
        this.notify(err?.message || '自动发现扫描失败', 'error')
      }
    },
    scheduleDiscoveryBackoffCheck(attempt) {
      const delays = [2000, 4000, 8000, 12000, 15000, 15000, 15000]
      if (!this.discoverDialog.open || !this.discoverDialog.pendingRequestIds.length) {
        this.discoverDialog.scanning = false
        return
      }
      if (attempt >= delays.length) {
        this.discoverDialog.scanning = false
        return
      }
      this.discoverTimer = setTimeout(() => {
        this.discoverTimer = null
        this.pollPendingDiscovery(attempt)
      }, delays[attempt])
    },
    async pollPendingDiscoveryNow() {
      this.cancelDiscoveryPoll()
      await this.pollPendingDiscovery(0)
    },
    async pollPendingDiscovery(attempt, reschedule = true) {
      const pending = [...this.discoverDialog.pendingRequestIds]
      if (!pending.length || !this.apiBase) {
        this.discoverDialog.scanning = false
        return
      }
      const controller = typeof AbortController !== 'undefined' ? new AbortController() : null
      this.discoverAbortController = controller
      try {
        for (const reqId of pending) {
          const config = controller ? { signal: controller.signal } : undefined
          const resp = await this.requireClient().get(
            `${this.apiBase}/discover/${encodeURIComponent(reqId)}`,
            config,
          )
          const payload = this.payloadOf(resp) || {}
          if (payload.status === 'completed' || payload.status === 'failed') {
            this.applyAsyncDiscoveryResult(payload)
          }
        }
      } catch (err) {
        if (err?.name === 'AbortError') return
      } finally {
        if (this.discoverAbortController === controller) {
          this.discoverAbortController = null
        }
      }
      if (reschedule && this.discoverDialog.open && this.discoverDialog.pendingRequestIds.length > 0) {
        this.scheduleDiscoveryBackoffCheck(attempt + 1)
      } else if (!this.discoverDialog.pendingRequestIds.length) {
        this.discoverDialog.scanning = false
      }
    },
    applyAsyncDiscoveryResult(result) {
      if (!result || !result.request_id || !this.discoverDialog.pendingRequestIds.includes(String(result.request_id))) return
      const reqId = String(result.request_id)
      this.discoverDialog.pendingRequestIds = this.discoverDialog.pendingRequestIds.filter((id) => id !== reqId)
      if (Array.isArray(result.items)) {
        const merged = [...this.discoverDialog.results]
        for (const item of result.items) {
          const dup = merged.some(
            (existing) =>
              existing.driver === item.driver &&
              existing.port === item.port &&
              (existing.serial || '') === (item.serial || ''),
          )
          if (!dup) merged.push(item)
        }
        this.discoverDialog.results = merged
      }
      if (result.errors?.length) {
        this.discoverDialog.errors.push(...result.errors)
      } else if (result.status === 'failed' && (result.error_message || result.error_code)) {
        this.discoverDialog.errors = [
          ...this.discoverDialog.errors,
          {
            driver_kind: result.driver_kind || '',
            error_code: result.error_code || '',
            error_message: result.error_message || '',
          },
        ]
      }
      if (!this.discoverDialog.pendingRequestIds.length) {
        this.cancelDiscoveryPoll()
        this.discoverDialog.scanning = false
      }
    },
    fillFormFromDiscovery(item) {
      const accessMode = this.discoverDialog.accessMode || 'host'
      const nodeUuid = accessMode === 'node' ? this.discoverDialog.nodeUuid : ''
      const defaultDriver = accessMode === 'network' ? 'snmp-ups' : 'usbhid-ups'
      this.closeDiscoverDialog()
      this.formDialog = {
        ...this.emptyFormState(),
        open: true,
        name: [item.mfr, item.model].filter(Boolean).join(' ') || item.ups_name || item.port || 'UPS',
        mfr: item.mfr || '',
        model: item.model || '',
        serial: item.serial || '',
        vendorId: item.matched_vendor_id || '',
        accessMode,
        nodeUuid,
        driver: item.driver || defaultDriver,
        port: item.port || 'auto',
      }
    },
    openEditDialog(item) {
      const conn = item.primaryConnection || (item.connections && item.connections[0]) || {}
      const params = conn.params || {}
      this.formDialog = {
        ...this.emptyFormState(),
        open: true,
        editingId: item.id,
        version: item.version || 1,
        connectionVersion: conn.version || 1,
        hasExistingSecret: Boolean(conn.hasSecret),
        name: item.name || '',
        location: item.location || '',
        description: item.description || '',
        vendorId: item.vendorId || '',
        mfr: item.mfr || '',
        model: item.model || '',
        serial: item.serial || '',
        accessMode: conn.accessMode || 'host',
        nodeUuid: conn.nodeUuid || '',
        driver: conn.driver || 'usbhid-ups',
        port: conn.port || 'auto',
        pollInterval: conn.pollInterval || 10,
        snmpVersion: params.snmp_version || 'v2c',
        secLevel: params.secLevel || 'authPriv',
        secName: params.secName || '',
        authProtocol: params.authProtocol || 'SHA',
        privProtocol: params.privProtocol || 'AES',
      }
    },
    async runVendorMatch() {
      this.formDialog.matching = true
      try {
        const resp = await this.requireClient().post(`${this.apiBase}/vendors/match`, {
          device_mfr: this.formDialog.mfr || this.formDialog.name || '',
          device_model: this.formDialog.model || this.formDialog.name || '',
          bus_type: this.formDialog.accessMode === 'network' ? 'snmp' : (this.formDialog.port || '').startsWith('/dev/tty') ? 'serial' : 'usb',
        })
        const payload = this.payloadOf(resp) || {}
        if (payload.matched && payload.result) {
          this.formDialog.vendorId = payload.result.vendorId || ''
          const tpl = payload.result.recommendedTemplate
          if (tpl?.driver) {
            this.formDialog.driver = tpl.driver
            if (tpl.default_port && (!this.formDialog.port || this.formDialog.port === 'auto')) {
              this.formDialog.port = tpl.default_port
            }
          }
          this.formDialog.matchLabel = `已匹配厂商：${payload.result.displayName}`
          if (!this.formDialog.mfr) this.formDialog.mfr = payload.result.displayName
        } else {
          this.formDialog.vendorId = ''
          this.formDialog.matchLabel = '未匹配到厂商，请核对制造商和型号，或手动选择驱动'
        }
      } catch (err) {
        this.formDialog.matchLabel = err?.message || '厂商匹配失败'
      } finally {
        this.formDialog.matching = false
      }
    },
    async submitForm() {
      const form = this.$refs.upsForm
      if (form && typeof form.validate === 'function') {
        const result = await form.validate()
        if (!result?.valid) return
      }
      this.formDialog.saving = true
      try {
        const params = {}
        const connection = {
          access_mode: this.formDialog.accessMode,
          node_uuid: this.formDialog.accessMode === 'node' ? this.formDialog.nodeUuid : '',
          driver_kind: 'nut',
          driver: this.formDialog.driver,
          port: String(this.formDialog.port || '').trim(),
          poll_interval: Number(this.formDialog.pollInterval || 10),
          params,
        }
        if (this.isSnmpMode) {
          connection.snmp_version = this.formDialog.snmpVersion
          if (this.formDialog.snmpVersion === 'v3') {
            connection.sec_level = this.formDialog.secLevel
            if (this.formDialog.secName) connection.sec_name = this.formDialog.secName
            if (this.formDialog.secLevel !== 'noAuthNoPriv') {
              connection.auth_protocol = this.formDialog.authProtocol
              if (this.formDialog.authPassword) connection.auth_password = this.formDialog.authPassword
            }
            if (this.formDialog.secLevel === 'authPriv') {
              connection.priv_protocol = this.formDialog.privProtocol
              if (this.formDialog.privPassword) connection.priv_password = this.formDialog.privPassword
            }
          } else if (this.formDialog.community) {
            connection.community = this.formDialog.community
          }
        }
        if (this.formDialog.editingId) {
          await this.requireClient().put(`${this.apiBase}/devices/${this.formDialog.editingId}`, {
            version: this.formDialog.version,
            connection_version: this.formDialog.connectionVersion,
            name: this.formDialog.name.trim(),
            location: this.formDialog.location,
            description: this.formDialog.description,
            vendor_id: this.formDialog.vendorId,
            mfr: this.formDialog.mfr,
            model: this.formDialog.model,
            serial: this.formDialog.serial,
            connection,
          })
          this.notify('UPS 更新成功')
          if (this.drawer.open && this.drawer.detail?.id === this.formDialog.editingId) {
            await this.openDetailDrawer({ id: this.formDialog.editingId })
          }
        } else {
          await this.requireClient().post(`${this.apiBase}/devices`, {
            name: this.formDialog.name.trim(),
            location: this.formDialog.location,
            description: this.formDialog.description,
            vendor_id: this.formDialog.vendorId,
            mfr: this.formDialog.mfr,
            model: this.formDialog.model,
            serial: this.formDialog.serial,
            connection,
          })
          this.notify('UPS 添加成功')
        }
        this.formDialog.open = false
        await this.reloadDevices()
      } catch (err) {
        this.notify(err?.message || '保存失败', 'error')
      } finally {
        this.formDialog.saving = false
      }
    },
    askDelete(item) {
      this.deleteDialog = { open: true, saving: false, item }
    },
    async confirmDelete() {
      const target = this.deleteDialog.item
      if (!target) return
      this.deleteDialog.saving = true
      try {
        await this.requireClient().delete(`${this.apiBase}/devices/${target.id}`, {
          data: { version: target.version },
        })
        this.deleteDialog.open = false
        if (this.drawer.detail?.id === target.id) {
          this.drawer.open = false
        }
        this.notify('UPS 已删除')
        await this.reloadDevices()
      } catch (err) {
        this.notify(err?.message || '删除失败', 'error')
      } finally {
        this.deleteDialog.saving = false
      }
    },
    async refreshCapabilities(upsId) {
      this.drawer.refreshingCaps = true
      try {
        await this.requireClient().post(`${this.apiBase}/devices/${upsId}/refresh-capabilities`, {})
        this.notify('能力刷新已提交')
        if (this.drawer.open && this.drawer.detail?.id === upsId) {
          await this.openDetailDrawer({ id: upsId })
        }
      } catch (err) {
        this.notify(err?.message || '刷新能力失败', 'error')
      } finally {
        this.drawer.refreshingCaps = false
      }
    },
    askExecuteCommand(command) {
      this.cmdDialog = { open: true, running: false, command, otpCode: '', idempotencyKey: crypto.randomUUID() }
    },
    async confirmExecuteCommand() {
      if (!this.canControl || this.cmdDialog.running || !this.drawer.detail || !this.cmdDialog.command) return
      this.cmdDialog.running = true
      try {
        await this.requireClient().post(`${this.apiBase}/devices/${this.drawer.detail.id}/commands`, {
          command: this.cmdDialog.command,
          otp_code: this.cmdDialog.otpCode,
          idempotency_key: this.cmdDialog.idempotencyKey,
        })
        this.cmdDialog.open = false
        this.cmdDialog.otpCode = ''
        this.notify(`指令 ${this.cmdDialog.command} 已提交`)
        await this.openDetailDrawer({ id: this.drawer.detail.id })
      } catch (err) {
        this.notify(err?.message || '指令执行失败', 'error')
      } finally {
        this.cmdDialog.running = false
      }
    },
    async ackEvent(evt) {
      if (!this.canOperate) return
      try {
        await this.requireClient().post(`${this.apiBase}/events/${evt.id}/ack`, {
          version: evt.version,
        })
        evt.acknowledged = true
        this.notify('事件已确认')
      } catch (err) {
        this.notify(err?.message || '确认事件失败', 'error')
      }
    },
    async connectStatusStream() {
      if (!this.apiBase || typeof EventSource === 'undefined') return
      try {
        const resp = await this.requireClient().get(`${this.apiBase}/streams/status/ticket`)
        const payload = this.payloadOf(resp) || {}
        const url = String(payload.url || '')
        if (!url) return
        this.closeStatusStream()
        const source = new EventSource(url)
        this.eventSource = source
        source.onmessage = (event) => this.handleStreamEvent(event)
        source.onopen = () => {
          this.streamReconnects = 0
        }
        source.onerror = () => {
          this.closeStatusStream()
          this.scheduleStreamReconnect()
        }
      } catch {
        this.scheduleStreamReconnect()
      }
    },
    handleStreamEvent(event) {
      let payload
      try {
        payload = JSON.parse(String(event?.data || '{}'))
      } catch {
        return
      }
      const eventType = payload?.event_type ?? payload?.eventType
      if (!eventType || !payload?.data) return
      if (eventType === 'ups.status') {
        const change = payload.data
        const target = this.devices.find((item) => item.id === change.upsId)
        if (target) {
          if (change.summaryStatus) target.summaryStatus = change.summaryStatus
          if (change.connectionState) target.connectionState = change.connectionState
          if (typeof change.healthScore === 'number') target.healthScore = change.healthScore
          if (change.batteryCharge !== undefined) target.batteryCharge = change.batteryCharge
          if (change.upsLoad !== undefined) target.upsLoad = change.upsLoad
        }
      } else if (eventType === 'ups.discovery.completed') {
        this.applyAsyncDiscoveryResult(payload.data)
      } else if (eventType === 'ups.capability.refreshed') {
        const change = payload.data
        if (change.status === 'failed') this.notify(change.error_message || '能力刷新失败', 'error')
        if (this.drawer.open && this.drawer.detail?.id === (change.ups_id || change.upsId)) this.openDetailDrawer({ id: this.drawer.detail.id })
      } else if (eventType === 'ups.recovery.changed') {
        if (this.viewMode === 'recovery') this.$refs.recoveryView?.load()
      } else if (String(eventType).startsWith('ups.device.')) {
        this.reloadDevices()
        if (this.viewMode === 'topology') {
          this.$refs.topologyView?.loadTopology()
        }
      } else if (String(eventType).startsWith('ups.topology.') || String(eventType).startsWith('ups.power_feed.')) {
        if (this.viewMode === 'topology') {
          this.$refs.topologyView?.loadTopology()
        }
      } else if (String(eventType).startsWith('ups.policy.') || String(eventType).startsWith('ups.protection.')) {
        if (this.viewMode === 'policy') {
          this.$refs.policyView?.loadAll()
        }
      }
    },
    scheduleStreamReconnect() {
      if (this.streamReconnects >= 5 || this.streamTimer) return
      const delay = 1000 * 2 ** this.streamReconnects++
      this.streamTimer = setTimeout(() => {
        this.streamTimer = null
        this.connectStatusStream()
      }, delay)
    },
    closeStatusStream() {
      if (this.streamTimer) {
        clearTimeout(this.streamTimer)
        this.streamTimer = null
      }
      if (this.eventSource) {
        this.eventSource.close()
        this.eventSource = null
      }
    },
  },
}
</script>

<style scoped>
.ups-surface-card {
  background-color: rgb(var(--v-theme-surface));
}

.ups-table-row {
  cursor: pointer;
}

/* Keep compact values and actions intact; scroll the table on narrow screens. */
.ups-device-table {
  block-size: auto;
  max-block-size: var(--sm-page-table-height, max(280px, calc(100dvh - 280px)));
}
.ups-device-table :deep(table) {
  min-inline-size: 1020px;
}
.ups-device-table :deep(.v-table__wrapper > table > :is(thead, tbody) > tr > :is(th, td)) {
  padding-inline: 10px;
}
.ups-device-table :deep(th),
.ups-device-table :deep(td:not(:nth-child(2)):not(:nth-child(3))) {
  white-space: nowrap;
}
.ups-device-table :deep(td:nth-child(2)) {
  min-inline-size: 128px;
}
.ups-device-table :deep(td:nth-child(3)) {
  min-inline-size: 200px;
  overflow-wrap: anywhere;
}
.ups-device-table :deep(.v-table__wrapper) {
  flex: 1 1 auto;
  overflow-x: auto;
}
.ups-device-table__actions {
  min-inline-size: 112px;
}

.ups-list-border {
  border: 1px solid rgba(var(--v-theme-on-surface), 0.1);
}

.ups-dot {
  display: inline-block;
  width: 9px;
  height: 9px;
  border-radius: 50%;
  flex-shrink: 0;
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
