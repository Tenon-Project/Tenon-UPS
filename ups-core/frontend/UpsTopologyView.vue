<template>
  <div class="ups-topology-view d-flex flex-column ga-3">
    <v-card variant="outlined" class="ups-surface-card">
      <v-card-text class="py-3 px-4">
        <div class="d-flex flex-wrap align-center justify-space-between ga-3">
          <div class="d-flex flex-wrap align-center ga-4 text-caption">
            <div class="d-flex align-center ga-1">
              <svg width="26" height="10" class="flex-shrink-0" aria-hidden="true">
                <line x1="0" y1="5" x2="26" y2="5" class="ups-legend-comm-line" stroke-dasharray="5 3" stroke-width="2" />
              </svg>
              <span>{{ tr('plugin.ups-core.topology.legendComm', '通信连接（虚线）') }}</span>
            </div>
            <div class="d-flex align-center ga-1">
              <svg width="26" height="10" class="flex-shrink-0" aria-hidden="true">
                <line x1="0" y1="5" x2="26" y2="5" class="ups-legend-power-ok" stroke-width="2.5" />
              </svg>
              <span>{{ tr('plugin.ups-core.topology.legendPowerOk', '供电正常（实线）') }}</span>
            </div>
            <div class="d-flex align-center ga-1">
              <svg width="26" height="10" class="flex-shrink-0" aria-hidden="true">
                <line x1="0" y1="5" x2="26" y2="5" class="ups-legend-power-warn" stroke-width="2.5" />
              </svg>
              <span>{{ tr('plugin.ups-core.topology.legendPowerWarn', '供电异常（实线）') }}</span>
            </div>
            <div class="d-flex align-center ga-1">
              <span class="ups-legend-insufficient-box" />
              <span>{{ tr('plugin.ups-core.topology.legendInsufficient', '冗余不足') }}</span>
            </div>
          </div>

          <div class="d-flex flex-wrap align-center ga-2">
            <v-chip
              v-if="canPolicy && pendingSourceUpsId"
              size="small"
              color="primary"
              variant="tonal"
              closable
              @click:close="pendingSourceUpsId = ''"
            >
              {{ tr('plugin.ups-core.topology.pendingSource', '已选起点 UPS：{name}').replace('{name}', upsNameById(pendingSourceUpsId)) }}
            </v-chip>
            <v-btn
              v-if="canPolicy"
              size="small"
              color="primary"
              variant="tonal"
              prepend-icon="mdi-plus"
              class="ups-topo-add-feed-btn"
              @click="openCreateFeedDialog()"
            >
              {{ tr('plugin.ups-core.topology.addFeed', '新增供电连线') }}
            </v-btn>
            <v-btn
              size="small"
              variant="text"
              prepend-icon="mdi-refresh"
              :loading="loading"
              @click="loadTopology"
            >
              {{ tr('plugin.ups-core.actions.refresh', '刷新') }}
            </v-btn>
          </div>
        </div>

        <div v-if="canPolicy && upsNodes.length && computeNodes.length" class="text-caption text-medium-emphasis mt-2">
          {{ tr('plugin.ups-core.topology.dragHint', '拖拽 UPS 右侧端口或点击端口后再点击目标节点即可新增供电关系') }}
        </div>
      </v-card-text>
    </v-card>

    <v-alert v-if="errorMessage" type="error" variant="tonal" density="compact">
      {{ errorMessage }}
    </v-alert>

    <v-skeleton-loader v-if="loading && !upsNodes.length && !computeNodes.length" type="article@2" />

    <v-card v-else-if="!upsNodes.length && !computeNodes.length" variant="outlined" class="ups-surface-card pa-8 text-center text-medium-emphasis">
      <StateIllustration name="no-clusters" />
      {{ tr('plugin.ups-core.topology.empty', '暂无 UPS 或受管节点，请先添加 UPS 设备') }}
    </v-card>

    <v-card v-else variant="outlined" class="ups-surface-card pa-4">
      <div class="ups-topology-scroll">
        <div ref="canvasEl" class="ups-topology-canvas">
          <!-- 左列：UPS 设备 -->
          <div class="ups-topo-col ups-topo-ups-col">
            <div class="text-caption font-weight-bold text-medium-emphasis mb-2">
              {{ tr('plugin.ups-core.topology.upsColumn', 'UPS 设备') }} ({{ upsNodes.length }})
            </div>
            <div class="d-flex flex-column ga-3">
              <div
                v-for="ups in upsNodes"
                :key="ups.id"
                :ref="(el) => setUpsRef(ups.id, el)"
                :data-ups-id="ups.id"
                class="ups-topo-card ups-topo-ups-node"
                :class="{ 'ups-topo-card--selected': pendingSourceUpsId === ups.id }"
              >
                <div class="d-flex align-center justify-space-between ga-2">
                  <div class="d-flex align-center ga-2 text-truncate">
                    <span class="ups-dot" :class="`ups-dot--${statusTone(ups.summary_status)}`" />
                    <span class="text-body-2 font-weight-medium text-truncate">{{ ups.name }}</span>
                  </div>
                  <v-chip size="x-small" variant="tonal" :color="healthColor(ups.health_score)">
                    {{ ups.health_score ?? 100 }}
                  </v-chip>
                </div>

                <div class="d-flex flex-wrap align-center ga-2 mt-2 text-caption text-medium-emphasis">
                  <v-chip
                    size="x-small"
                    variant="outlined"
                    :color="commBadgeColor(ups)"
                    class="ups-topo-comm-chip"
                  >
                    {{ ups.access_mode || 'host' }}
                  </v-chip>
                  <span v-if="ups.battery_charge != null">{{ Number(ups.battery_charge).toFixed(0) }}%</span>
                  <span v-if="ups.battery_runtime_seconds != null">{{ formatRuntime(ups.battery_runtime_seconds) }}</span>
                </div>

                <div
                  v-if="canPolicy"
                  class="ups-topo-port-out"
                  :class="{ 'ups-topo-port-out--active': pendingSourceUpsId === ups.id }"
                  :title="tr('plugin.ups-core.topology.addFeed', '新增供电连线')"
                  draggable="true"
                  @dragstart="onPortDragStart($event, ups)"
                  @dragend="onPortDragEnd"
                  @click.stop="onPortClick(ups)"
                >
                  <v-icon icon="mdi-power-plug-outline" size="14" />
                </div>
              </div>
            </div>
          </div>

          <!-- 中间 SVG 连线层：通信虚线 + 供电实线 -->
          <div ref="svgWrapEl" class="ups-topo-svg-col">
            <svg
              class="ups-topology-svg"
              :viewBox="`0 0 ${effectiveWidth} ${effectiveHeight}`"
              :style="{ height: `${effectiveHeight}px` }"
              preserveAspectRatio="none"
            >
              <!-- 通信连接（虚线） -->
              <g class="ups-comm-edges-layer">
                <g v-for="edge in drawableCommEdges" :key="`comm-${edge.id || `${edge.ups_id}-${edge.node_uuid}`}`">
                  <path
                    class="ups-comm-edge"
                    :class="`ups-comm-edge--${commStateTone(edge.state)}`"
                    :data-edge-id="edge.id"
                    :data-access-mode="edge.access_mode"
                    :d="edgePath(edge.ups_id, edge.node_uuid, -14)"
                    stroke-dasharray="6 4"
                    fill="none"
                  >
                    <title>{{ `${edge.access_mode} · ${edge.driver || ''}:${edge.port || ''} (${edge.state || 'unknown'})` }}</title>
                  </path>
                  <g
                    class="ups-comm-label"
                    :transform="`translate(${edgeMidpoint(edge.ups_id, edge.node_uuid, -14).x}, ${edgeMidpoint(edge.ups_id, edge.node_uuid, -14).y - 8})`"
                  >
                    <text text-anchor="middle" class="ups-svg-comm-text">
                      {{ edge.access_mode }} · {{ edge.state || 'unknown' }}
                    </text>
                  </g>
                </g>
              </g>

              <!-- 实际供电关系（实线） -->
              <g class="ups-power-edges-layer">
                <g
                  v-for="feed in drawablePowerFeeds"
                  :key="`feed-${feed.id}`"
                  class="ups-power-edge-group"
                  @click="onPowerFeedClick(feed)"
                >
                  <path
                    class="ups-power-edge"
                    :class="feedEdgeClass(feed)"
                    :data-feed-id="feed.id"
                    :d="edgePath(feed.ups_id, feed.node_uuid, feedOffset(feed))"
                    fill="none"
                  >
                    <title>{{ `${upsNameById(feed.ups_id)} → ${nodeNameByUuid(feed.node_uuid)} (${feed.psu_slot})` }}</title>
                  </path>
                  <g
                    class="ups-power-label"
                    :transform="`translate(${edgeMidpoint(feed.ups_id, feed.node_uuid, feedOffset(feed)).x}, ${edgeMidpoint(feed.ups_id, feed.node_uuid, feedOffset(feed)).y})`"
                  >
                    <rect x="-32" y="-10" width="64" height="20" rx="10" class="ups-svg-pill" :class="feedPillClass(feed)" />
                    <text x="0" y="4" text-anchor="middle" class="ups-svg-pill-text">
                      {{ feed.psu_slot || 'psu1' }}
                    </text>
                  </g>
                </g>
              </g>
            </svg>
          </div>

          <!-- 右列：受管节点 -->
          <div class="ups-topo-col ups-topo-node-col">
            <div class="text-caption font-weight-bold text-medium-emphasis mb-2">
              {{ tr('plugin.ups-core.topology.nodeColumn', '受管节点') }} ({{ computeNodes.length }})
            </div>
            <div class="d-flex flex-column ga-3">
              <div
                v-for="node in computeNodes"
                :key="node.node_uuid"
                :ref="(el) => setNodeRef(node.node_uuid, el)"
                :data-node-uuid="node.node_uuid"
                class="ups-topo-card ups-topo-compute-node"
                :class="{
                  'ups-topo-compute-node--insufficient': node.redundancy_ok === false,
                  'ups-topo-compute-node--drop-ready': Boolean(pendingSourceUpsId || dragState.upsId),
                }"
                @dragover.prevent
                @drop="onNodeDrop($event, node)"
                @click="onNodeCardClick(node)"
              >
                <div class="d-flex align-center justify-space-between ga-2">
                  <div class="text-body-2 font-weight-medium text-truncate">
                    {{ node.name || node.node_uuid }}
                  </div>
                  <div class="d-flex align-center ga-1 flex-shrink-0">
                    <v-chip
                      size="x-small"
                      variant="tonal"
                      :color="node.redundancy_ok === false ? 'error' : 'success'"
                      class="ups-topo-redundancy-chip"
                    >
                      {{ node.available_supplies ?? 0 }} / {{ node.min_supplies ?? 1 }}
                    </v-chip>
                    <v-btn
                      v-if="canPolicy"
                      icon="mdi-tune"
                      size="x-small"
                      variant="text"
                      class="ups-topo-edit-req-btn"
                      @click.stop="openNodeReqDialog(node)"
                    />
                  </div>
                </div>

                <div class="d-flex flex-wrap align-center ga-2 mt-1 text-caption text-medium-emphasis">
                  <span v-if="node.redundancy_ok === false" class="text-error font-weight-medium">
                    {{ tr('plugin.ups-core.topology.redundancyInsufficient', '冗余不足') }}
                  </span>
                  <span>P{{ node.priority ?? 100 }}</span>
                  <span>{{ node.shutdown_seconds ?? 120 }}s</span>
                  <span v-if="Array.isArray(node.depends_on) && node.depends_on.length">
                    · {{ tr('plugin.ups-core.topology.dependsOn', '依赖') }} {{ node.depends_on.length }}
                  </span>
                </div>

                <div v-if="feedsForNode(node.node_uuid).length" class="d-flex flex-wrap ga-1 mt-2" @click.stop>
                  <v-chip
                    v-for="feed in feedsForNode(node.node_uuid)"
                    :key="feed.id"
                    size="x-small"
                    variant="tonal"
                    :color="!feed.enabled ? 'default' : (feed.available === false ? 'error' : 'primary')"
                    class="ups-topo-feed-chip"
                    @click="onPowerFeedClick(feed)"
                  >
                    {{ upsNameById(feed.ups_id) }} · {{ feed.psu_slot || 'psu1' }}
                  </v-chip>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </v-card>

    <!-- 新增 / 编辑供电连线弹窗 -->
    <v-dialog v-model="feedDialog.open" max-width="480" persistent>
      <v-card class="ups-feed-dialog">
        <v-card-title>
          {{ feedDialog.editingId ? tr('plugin.ups-core.topology.editFeed', '编辑供电连线') : tr('plugin.ups-core.topology.addFeed', '新增供电连线') }}
        </v-card-title>
        <v-card-text>
          <v-row dense>
            <v-col cols="12">
              <v-select
                v-model="feedDialog.upsId"
                :label="tr('plugin.ups-core.topology.upsDevice', 'UPS 设备')"
                :items="upsNodes"
                item-title="name"
                item-value="id"
                :disabled="Boolean(feedDialog.editingId) || !canPolicy"
                density="compact"
                variant="outlined"
              />
            </v-col>
            <v-col cols="12">
              <v-select
                v-model="feedDialog.nodeUuid"
                :label="tr('plugin.ups-core.topology.targetNode', '受管节点')"
                :items="allNodeOptions"
                item-title="title"
                item-value="value"
                :disabled="Boolean(feedDialog.editingId) || !canPolicy"
                density="compact"
                variant="outlined"
              />
            </v-col>
            <v-col cols="12" sm="6">
              <v-text-field
                v-model="feedDialog.psuSlot"
                :label="tr('plugin.ups-core.topology.psuSlot', 'PSU 插槽')"
                :disabled="!canPolicy"
                density="compact"
                variant="outlined"
              />
            </v-col>
            <v-col cols="12" sm="6">
              <v-text-field
                v-model.number="feedDialog.weight"
                type="number"
                min="1"
                :label="tr('plugin.ups-core.topology.weight', '供电权重')"
                :disabled="!canPolicy"
                density="compact"
                variant="outlined"
              />
            </v-col>
            <v-col cols="12">
              <v-text-field
                v-model="feedDialog.notes"
                :label="tr('plugin.ups-core.topology.notes', '备注')"
                :disabled="!canPolicy"
                density="compact"
                variant="outlined"
              />
            </v-col>
            <v-col cols="12">
              <v-switch
                v-model="feedDialog.enabled"
                :label="tr('plugin.ups-core.topology.enabled', '启用此供电链路')"
                :disabled="!canPolicy"
                density="compact"
                color="primary"
                hide-details
              />
            </v-col>
          </v-row>
        </v-card-text>
        <v-card-actions>
          <v-btn
            v-if="feedDialog.editingId && canPolicy"
            color="error"
            variant="text"
            class="ups-delete-feed-btn"
            :loading="feedDialog.deleting"
            @click="deleteFeed"
          >
            {{ tr('plugin.ups-core.topology.deleteFeed', '删除连线') }}
          </v-btn>
          <v-spacer />
          <v-btn variant="text" @click="feedDialog.open = false">
            {{ tr('plugin.ups-core.actions.cancel', '取消') }}
          </v-btn>
          <v-btn
            v-if="canPolicy"
            color="primary"
            class="ups-save-feed-btn"
            :loading="feedDialog.saving"
            @click="saveFeed"
          >
            {{ tr('plugin.ups-core.actions.save', '保存') }}
          </v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>

    <!-- 编辑节点供电需求弹窗 -->
    <v-dialog v-model="reqDialog.open" max-width="480" persistent>
      <v-card class="ups-req-dialog">
        <v-card-title>
          {{ tr('plugin.ups-core.topology.editRequirement', '编辑节点供电需求') }} · {{ reqDialog.nodeName }}
        </v-card-title>
        <v-card-text>
          <v-row dense>
            <v-col cols="12" sm="4">
              <v-text-field
                v-model.number="reqDialog.minSupplies"
                type="number"
                min="1"
                max="16"
                :label="tr('plugin.ups-core.topology.minSupplies', '最少可用供电数')"
                :disabled="!canPolicy"
                density="compact"
                variant="outlined"
              />
            </v-col>
            <v-col cols="12" sm="4">
              <v-text-field
                v-model.number="reqDialog.priority"
                type="number"
                min="0"
                :label="tr('plugin.ups-core.topology.priority', '保护优先级')"
                :disabled="!canPolicy"
                density="compact"
                variant="outlined"
              />
            </v-col>
            <v-col cols="12" sm="4">
              <v-text-field
                v-model.number="reqDialog.shutdownSeconds"
                type="number"
                min="5"
                max="3600"
                :label="tr('plugin.ups-core.topology.shutdownSeconds', '关机等待时间（秒）')"
                :disabled="!canPolicy"
                density="compact"
                variant="outlined"
              />
            </v-col>
            <v-col cols="12">
              <v-select
                v-model="reqDialog.dependsOn"
                :label="tr('plugin.ups-core.topology.dependsOn', '前置依赖节点')"
                :items="dependencyNodeOptions"
                item-title="title"
                item-value="value"
                multiple
                chips
                clearable
                :disabled="!canPolicy"
                density="compact"
                variant="outlined"
              />
            </v-col>
          </v-row>
        </v-card-text>
        <v-card-actions>
          <v-spacer />
          <v-btn variant="text" @click="reqDialog.open = false">
            {{ tr('plugin.ups-core.actions.cancel', '取消') }}
          </v-btn>
          <v-btn
            v-if="canPolicy"
            color="primary"
            class="ups-save-req-btn"
            :loading="reqDialog.saving"
            @click="saveNodeRequirement"
          >
            {{ tr('plugin.ups-core.actions.save', '保存') }}
          </v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>
  </div>
</template>

<script>
import { StateIllustration } from '@tenon/plugin-ui'
export default {
  components: { StateIllustration },
  name: 'UpsTopologyView',
  inject: {
    httpClient: { default: null },
    pluginFrontendHost: { default: null },
  },
  props: {
    apiBase: { type: String, default: '' },
    canPolicy: { type: Boolean, default: false },
    visibleNodes: { type: Array, default: () => [] },
  },
  emits: ['notify', 'changed'],
  data() {
    return {
      loading: false,
      errorMessage: '',
      upsNodes: [],
      computeNodes: [],
      commEdges: [],
      powerFeeds: [],
      pendingSourceUpsId: '',
      dragState: { upsId: '' },
      upsYMap: {},
      nodeYMap: {},
      canvasWidth: 280,
      canvasHeight: 240,
      resizeObserver: null,
      feedDialog: this.emptyFeedDialog(),
      reqDialog: this.emptyReqDialog(),
    }
  },
  created() {
    this.upsRefs = {}
    this.nodeRefs = {}
  },
  computed: {
    computeNodeIds() {
      return new Set(this.computeNodes.map((n) => String(n.node_uuid)))
    },
    upsNodeIds() {
      return new Set(this.upsNodes.map((u) => String(u.id)))
    },
    drawableCommEdges() {
      return this.commEdges.filter(
        (edge) =>
          edge &&
          this.upsNodeIds.has(String(edge.ups_id)) &&
          edge.node_uuid &&
          this.computeNodeIds.has(String(edge.node_uuid)),
      )
    },
    drawablePowerFeeds() {
      return this.powerFeeds.filter(
        (feed) =>
          feed &&
          this.upsNodeIds.has(String(feed.ups_id)) &&
          this.computeNodeIds.has(String(feed.node_uuid)),
      )
    },
    allNodeOptions() {
      const map = new Map()
      for (const n of this.computeNodes) {
        map.set(String(n.node_uuid), {
          value: String(n.node_uuid),
          title: n.name || String(n.node_uuid),
        })
      }
      for (const n of this.visibleNodes || []) {
        const uuid = String(n.nodeUuid || n.node_uuid || '')
        if (uuid && !map.has(uuid)) {
          map.set(uuid, { value: uuid, title: n.name || uuid })
        }
      }
      return Array.from(map.values())
    },
    dependencyNodeOptions() {
      return this.allNodeOptions.filter((opt) => opt.value !== this.reqDialog.nodeUuid)
    },
    effectiveWidth() {
      return this.canvasWidth > 40 ? this.canvasWidth : 280
    },
    effectiveHeight() {
      const rowCount = Math.max(this.upsNodes.length, this.computeNodes.length, 1)
      return Math.max(this.canvasHeight || 0, rowCount * 108 + 24, 180)
    },
  },
  mounted() {
    this.loadTopology()
    if (typeof ResizeObserver !== 'undefined' && this.$refs.canvasEl) {
      this.resizeObserver = new ResizeObserver(() => this.measureLayout())
      this.resizeObserver.observe(this.$refs.canvasEl)
    }
  },
  beforeUnmount() {
    if (this.resizeObserver) {
      this.resizeObserver.disconnect()
      this.resizeObserver = null
    }
  },
  methods: {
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
    emptyFeedDialog() {
      return {
        open: false,
        saving: false,
        deleting: false,
        editingId: null,
        version: 1,
        upsId: '',
        nodeUuid: '',
        psuSlot: 'psu1',
        weight: 1,
        enabled: true,
        notes: '',
      }
    },
    emptyReqDialog() {
      return {
        open: false,
        saving: false,
        nodeUuid: '',
        nodeName: '',
        version: 1,
        minSupplies: 1,
        priority: 100,
        shutdownSeconds: 120,
        dependsOn: [],
      }
    },
    setUpsRef(id, el) {
      if (el) this.upsRefs[id] = el
      else delete this.upsRefs[id]
    },
    setNodeRef(uuid, el) {
      if (el) this.nodeRefs[uuid] = el
      else delete this.nodeRefs[uuid]
    },
    measureLayout() {
      const canvasEl = this.$refs.canvasEl
      const svgWrapEl = this.$refs.svgWrapEl
      if (!canvasEl) return
      const canvasRect = canvasEl.getBoundingClientRect ? canvasEl.getBoundingClientRect() : null
      if (!canvasRect || canvasRect.height === 0) return

      const svgRect = svgWrapEl?.getBoundingClientRect ? svgWrapEl.getBoundingClientRect() : null
      if (svgRect && svgRect.width > 40) {
        this.canvasWidth = Math.round(svgRect.width)
      }
      this.canvasHeight = Math.round(canvasRect.height)

      const nextUpsY = {}
      for (const [id, el] of Object.entries(this.upsRefs)) {
        const rect = el.getBoundingClientRect ? el.getBoundingClientRect() : null
        if (rect && rect.height > 0) {
          nextUpsY[id] = Math.round(rect.top - canvasRect.top + rect.height / 2)
        }
      }
      this.upsYMap = nextUpsY

      const nextNodeY = {}
      for (const [uuid, el] of Object.entries(this.nodeRefs)) {
        const rect = el.getBoundingClientRect ? el.getBoundingClientRect() : null
        if (rect && rect.height > 0) {
          nextNodeY[uuid] = Math.round(rect.top - canvasRect.top + rect.height / 2)
        }
      }
      this.nodeYMap = nextNodeY
    },
    upsCenterY(upsId) {
      if (this.upsYMap[upsId] > 0) return this.upsYMap[upsId]
      const idx = this.upsNodes.findIndex((u) => String(u.id) === String(upsId))
      return 52 + Math.max(0, idx) * 108
    },
    nodeCenterY(nodeUuid) {
      if (this.nodeYMap[nodeUuid] > 0) return this.nodeYMap[nodeUuid]
      const idx = this.computeNodes.findIndex((n) => String(n.node_uuid) === String(nodeUuid))
      return 52 + Math.max(0, idx) * 108
    },
    edgePath(upsId, nodeUuid, yOffset = 0) {
      const y1 = this.upsCenterY(upsId) + yOffset
      const y2 = this.nodeCenterY(nodeUuid) + yOffset
      const w = this.effectiveWidth
      const cx = Math.round(w * 0.5)
      return `M 0 ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${w} ${y2}`
    },
    edgeMidpoint(upsId, nodeUuid, yOffset = 0) {
      const y1 = this.upsCenterY(upsId) + yOffset
      const y2 = this.nodeCenterY(nodeUuid) + yOffset
      return {
        x: Math.round(this.effectiveWidth * 0.5),
        y: Math.round((y1 + y2) * 0.5),
      }
    },
    feedOffset(feed) {
      const siblings = this.drawablePowerFeeds.filter(
        (f) => String(f.ups_id) === String(feed.ups_id) && String(f.node_uuid) === String(feed.node_uuid),
      )
      const hasComm = this.drawableCommEdges.some(
        (e) => String(e.ups_id) === String(feed.ups_id) && String(e.node_uuid) === String(feed.node_uuid),
      )
      const idx = siblings.findIndex((f) => String(f.id) === String(feed.id))
      const baseOffset = (idx - (siblings.length - 1) / 2) * 22
      return baseOffset + (hasComm ? 10 : 0)
    },
    upsNameById(upsId) {
      const hit = this.upsNodes.find((u) => String(u.id) === String(upsId))
      return hit?.name || String(upsId || '')
    },
    nodeNameByUuid(nodeUuid) {
      const hit = this.computeNodes.find((n) => String(n.node_uuid) === String(nodeUuid))
      return hit?.name || String(nodeUuid || '')
    },
    feedsForNode(nodeUuid) {
      return this.powerFeeds.filter((f) => String(f.node_uuid) === String(nodeUuid))
    },
    statusTone(status) {
      if (status === 'critical' || status === 'fsd' || status === 'lost') return 'error'
      if (status === 'on_battery' || status === 'alarm' || status === 'warning' || status === 'stale') return 'warning'
      if (status === 'online' || status === 'charging') return 'success'
      return 'neutral'
    },
    commStateTone(state) {
      if (state === 'connected' || state === 'online' || state === 'ok') return 'success'
      if (state === 'stale' || state === 'pending' || state === 'degraded') return 'warning'
      if (state === 'lost' || state === 'error' || state === 'disconnected') return 'error'
      return 'neutral'
    },
    commBadgeColor(ups) {
      const edge = this.commEdges.find((e) => String(e.ups_id) === String(ups.id))
      if (!edge) return 'default'
      const tone = this.commStateTone(edge.state)
      return tone === 'neutral' ? 'default' : tone
    },
    healthColor(score) {
      if (score >= 85) return 'success'
      if (score >= 60) return 'warning'
      return 'error'
    },
    feedEdgeClass(feed) {
      if (feed.enabled === false) return 'ups-power-edge--disabled'
      if (feed.available === false) return 'ups-power-edge--error'
      return 'ups-power-edge--ok'
    },
    feedPillClass(feed) {
      if (feed.enabled === false) return 'ups-svg-pill--disabled'
      if (feed.available === false) return 'ups-svg-pill--error'
      return 'ups-svg-pill--ok'
    },
    formatRuntime(seconds) {
      if (seconds == null || Number.isNaN(Number(seconds))) return '--'
      const total = Math.max(0, Math.floor(Number(seconds)))
      const mins = Math.floor(total / 60)
      if (mins >= 60) return `${Math.floor(mins / 60)}h ${mins % 60}m`
      return `${mins}m ${total % 60}s`
    },
    async loadTopology() {
      if (!this.apiBase) return
      this.loading = true
      this.errorMessage = ''
      try {
        const resp = await this.requireClient().get(`${this.apiBase}/topology`)
        const payload = this.payloadOf(resp) || {}
        this.upsNodes = Array.isArray(payload.ups_nodes) ? payload.ups_nodes : []
        this.computeNodes = Array.isArray(payload.compute_nodes) ? payload.compute_nodes : []
        this.commEdges = Array.isArray(payload.comm_edges) ? payload.comm_edges : []
        this.powerFeeds = Array.isArray(payload.power_feeds) ? payload.power_feeds : []
        this.$nextTick(() => this.measureLayout())
      } catch (err) {
        this.errorMessage = err?.message || '加载供电拓扑失败'
      } finally {
        this.loading = false
      }
    },
    onPortClick(ups) {
      if (!this.canPolicy) return
      this.pendingSourceUpsId = this.pendingSourceUpsId === ups.id ? '' : ups.id
    },
    onPortDragStart(event, ups) {
      if (!this.canPolicy) return
      this.dragState.upsId = ups.id
      if (event?.dataTransfer) {
        event.dataTransfer.effectAllowed = 'link'
        event.dataTransfer.setData('text/plain', String(ups.id))
      }
    },
    onPortDragEnd() {
      this.dragState.upsId = ''
    },
    onNodeDrop(event, node) {
      if (!this.canPolicy) return
      const droppedUpsId = event?.dataTransfer?.getData('text/plain') || this.dragState.upsId
      this.dragState.upsId = ''
      if (droppedUpsId) {
        this.openCreateFeedDialog(droppedUpsId, node.node_uuid)
      }
    },
    onNodeCardClick(node) {
      if (this.canPolicy && this.pendingSourceUpsId) {
        const upsId = this.pendingSourceUpsId
        this.pendingSourceUpsId = ''
        this.openCreateFeedDialog(upsId, node.node_uuid)
        return
      }
      this.openNodeReqDialog(node)
    },
    openCreateFeedDialog(upsId = '', nodeUuid = '') {
      if (!this.canPolicy) return
      this.feedDialog = {
        ...this.emptyFeedDialog(),
        open: true,
        upsId: upsId || this.upsNodes[0]?.id || '',
        nodeUuid: nodeUuid || this.allNodeOptions[0]?.value || '',
      }
    },
    onPowerFeedClick(feed) {
      this.feedDialog = {
        ...this.emptyFeedDialog(),
        open: true,
        editingId: feed.id,
        version: feed.version ?? 1,
        upsId: feed.ups_id,
        nodeUuid: feed.node_uuid,
        psuSlot: feed.psu_slot || 'psu1',
        weight: feed.weight ?? 1,
        enabled: feed.enabled !== false,
        notes: feed.notes || '',
      }
    },
    async saveFeed() {
      if (!this.canPolicy) return
      this.feedDialog.saving = true
      try {
        if (this.feedDialog.editingId) {
          await this.requireClient().patch(`${this.apiBase}/power-feeds/${this.feedDialog.editingId}`, {
            version: Number(this.feedDialog.version || 1),
            psu_slot: String(this.feedDialog.psuSlot || 'psu1').trim() || 'psu1',
            weight: Math.max(1, Number(this.feedDialog.weight || 1)),
            enabled: Boolean(this.feedDialog.enabled),
            notes: String(this.feedDialog.notes || '').trim(),
          })
          this.notify(this.tr('plugin.ups-core.topology.feedUpdated', '供电连线已更新'))
        } else {
          await this.requireClient().post(`${this.apiBase}/power-feeds`, {
            ups_id: this.feedDialog.upsId,
            node_uuid: this.feedDialog.nodeUuid,
            psu_slot: String(this.feedDialog.psuSlot || 'psu1').trim() || 'psu1',
            weight: Math.max(1, Number(this.feedDialog.weight || 1)),
            enabled: Boolean(this.feedDialog.enabled),
            notes: String(this.feedDialog.notes || '').trim(),
          })
          this.notify(this.tr('plugin.ups-core.topology.feedCreated', '供电连线已添加'))
        }
        this.feedDialog.open = false
        await this.loadTopology()
        this.$emit('changed')
      } catch (err) {
        this.notify(err?.message || '保存供电连线失败', 'error')
      } finally {
        this.feedDialog.saving = false
      }
    },
    async deleteFeed() {
      if (!this.canPolicy || !this.feedDialog.editingId) return
      this.feedDialog.deleting = true
      try {
        await this.requireClient().delete(`${this.apiBase}/power-feeds/${this.feedDialog.editingId}`, {
          data: { version: Number(this.feedDialog.version || 1) },
        })
        this.feedDialog.open = false
        this.notify(this.tr('plugin.ups-core.topology.feedDeleted', '供电连线已删除'))
        await this.loadTopology()
        this.$emit('changed')
      } catch (err) {
        this.notify(err?.message || '删除供电连线失败', 'error')
      } finally {
        this.feedDialog.deleting = false
      }
    },
    openNodeReqDialog(node) {
      this.reqDialog = {
        open: true,
        saving: false,
        nodeUuid: node.node_uuid,
        nodeName: node.name || node.node_uuid,
        version: node.version ?? 1,
        minSupplies: node.min_supplies ?? 1,
        priority: node.priority ?? 100,
        shutdownSeconds: node.shutdown_seconds ?? 120,
        dependsOn: Array.isArray(node.depends_on) ? [...node.depends_on] : [],
      }
    },
    async saveNodeRequirement() {
      if (!this.canPolicy || !this.reqDialog.nodeUuid) return
      this.reqDialog.saving = true
      try {
        await this.requireClient().put(`${this.apiBase}/node-requirements/${this.reqDialog.nodeUuid}`, {
          min_supplies: Math.max(1, Number(this.reqDialog.minSupplies ?? 1)),
          priority: Math.max(0, Number(this.reqDialog.priority ?? 100)),
          depends_on: Array.isArray(this.reqDialog.dependsOn) ? this.reqDialog.dependsOn : [],
          shutdown_seconds: Math.max(5, Number(this.reqDialog.shutdownSeconds ?? 120)),
          version: Number(this.reqDialog.version || 1),
        })
        this.reqDialog.open = false
        this.notify(this.tr('plugin.ups-core.topology.reqUpdated', '节点供电需求已更新'))
        await this.loadTopology()
        this.$emit('changed')
      } catch (err) {
        this.notify(err?.message || '更新节点供电需求失败', 'error')
      } finally {
        this.reqDialog.saving = false
      }
    },
  },
}
</script>

<style scoped>
.ups-surface-card {
  background-color: rgb(var(--v-theme-surface));
}

.ups-topology-scroll {
  overflow-x: auto;
}

.ups-topology-canvas {
  display: grid;
  grid-template-columns: minmax(210px, 270px) minmax(180px, 1fr) minmax(230px, 300px);
  align-items: start;
  min-width: 660px;
}

.ups-topo-col {
  min-width: 0;
}

.ups-topo-svg-col {
  position: relative;
  min-width: 160px;
}

.ups-topology-svg {
  width: 100%;
  display: block;
  overflow: visible;
}

.ups-topo-card {
  position: relative;
  padding: 12px 14px;
  border-radius: 8px;
  border: 1px solid rgba(var(--v-theme-on-surface), 0.14);
  background-color: rgba(var(--v-theme-on-surface), 0.02);
  transition: opacity var(--tenon-motion-duration-short, 150ms) var(--tenon-motion-ease-standard, cubic-bezier(0.25, 0.1, 0.25, 1));
}

.ups-topo-card--selected {
  border-color: rgb(var(--v-theme-primary));
  background-color: rgba(var(--v-theme-primary), 0.08);
}

.ups-topo-compute-node {
  cursor: pointer;
}

.ups-topo-compute-node--insufficient {
  border: 1.5px solid rgb(var(--v-theme-error));
  background-color: rgba(var(--v-theme-error), 0.07);
}

.ups-topo-compute-node--drop-ready {
  border-style: dashed;
  border-color: rgb(var(--v-theme-primary));
}

.ups-topo-port-out {
  position: absolute;
  right: -11px;
  top: 50%;
  transform: translateY(-50%);
  width: 22px;
  height: 22px;
  border-radius: 50%;
  display: flex;
  align-items: center;
  justify-content: center;
  background-color: rgb(var(--v-theme-surface));
  border: 1.5px solid rgb(var(--v-theme-primary));
  color: rgb(var(--v-theme-primary));
  cursor: crosshair;
  z-index: 2;
}

.ups-topo-port-out--active {
  background-color: rgb(var(--v-theme-primary));
  color: rgb(var(--v-theme-on-primary));
}

.ups-topo-feed-chip {
  cursor: pointer;
}

.ups-legend-comm-line {
  stroke: rgba(var(--v-theme-on-surface), 0.55);
}

.ups-legend-power-ok {
  stroke: rgb(var(--v-theme-success));
}

.ups-legend-power-warn {
  stroke: rgb(var(--v-theme-error));
}

.ups-legend-insufficient-box {
  display: inline-block;
  width: 12px;
  height: 12px;
  border-radius: 3px;
  border: 1.5px solid rgb(var(--v-theme-error));
  background-color: rgba(var(--v-theme-error), 0.12);
}

.ups-comm-edge {
  stroke-width: 1.8;
  opacity: 0.8;
}

.ups-comm-edge--success {
  stroke: rgb(var(--v-theme-success));
}

.ups-comm-edge--warning {
  stroke: rgb(var(--v-theme-warning));
}

.ups-comm-edge--error {
  stroke: rgb(var(--v-theme-error));
}

.ups-comm-edge--neutral {
  stroke: rgba(var(--v-theme-on-surface), 0.45);
}

.ups-power-edge-group {
  cursor: pointer;
}

.ups-power-edge {
  stroke-width: 2.5;
}

.ups-power-edge--ok {
  stroke: rgb(var(--v-theme-success));
}

.ups-power-edge--error {
  stroke: rgb(var(--v-theme-error));
}

.ups-power-edge--disabled {
  stroke: rgba(var(--v-theme-on-surface), 0.32);
  opacity: 0.65;
}

.ups-svg-comm-text {
  font-size: 10px;
  fill: rgba(var(--v-theme-on-surface), 0.65);
}

.ups-svg-pill {
  fill: rgb(var(--v-theme-surface));
  stroke-width: 1.2;
}

.ups-svg-pill--ok {
  stroke: rgb(var(--v-theme-success));
}

.ups-svg-pill--error {
  stroke: rgb(var(--v-theme-error));
}

.ups-svg-pill--disabled {
  stroke: rgba(var(--v-theme-on-surface), 0.35);
}

.ups-svg-pill-text {
  font-size: 10px;
  font-weight: 600;
  fill: rgb(var(--v-theme-on-surface));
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
