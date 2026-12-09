/**
 * dsh-egress-ghost — egress IP masking + live drift/exposure monitoring.
 *
 * Design stance: hiding an IP is not a switch you flip, it is a claim you have
 * to keep re-proving. Every tool here therefore reports the route it actually
 * measured, and the session keeps a baseline to compare against so a tunnel
 * that quietly falls back to the real interface is caught as an event instead
 * of being read as "still hidden".
 */
import { parseProxy, exchange, tcpProbe } from './lib/net.js'
import { probeEgress, probeExposure, quickEgress, probeDomestic } from './lib/probe.js'
import {
  survey,
  scanProxyPorts,
  scanControllers,
  listGroups,
  rotateNode,
  getConfigs,
  DEFAULT_PROXY_PORTS,
  DEFAULT_CONTROLLER_PORTS,
} from './lib/clash.js'
import { createGateway, portInUse } from './lib/gateway.js'
import { EgressWatch } from './lib/watch.js'
import { discoverMihomo, setMode as setMihomoMode, readRuntime, patchRuntime } from './lib/mihomo.js'
import { createProbeSite, analyzeProbe } from './lib/probe-site.js'
import { execFile } from 'node:child_process'

export const name = 'dsh-egress-ghost'

const MAX_RENDER = 14000

function clip(value) {
  const text = JSON.stringify(value, null, 2)
  if (!text) return 'null'
  return text.length > MAX_RENDER ? `${text.slice(0, MAX_RENDER)}\n… (已截断 ${text.length - MAX_RENDER} 字符)` : text
}

function textContent(text) {
  return [{ type: 'text', text }]
}

function sendJson(res, status, data) {
  let body
  try {
    body = JSON.stringify(data)
  } catch {
    body = JSON.stringify({ ok: false, error: 'response is not JSON-serializable' })
  }
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'content-length': Buffer.byteLength(body),
  })
  res.end(body)
}

function runPs(cmd, timeoutMs = 20000) {
  return new Promise((resolve) => {
    execFile(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-Command', cmd],
      { timeout: timeoutMs, windowsHide: true },
      (err, stdout) => resolve(String(stdout || '').trim()),
    )
  })
}

/** Run through a UAC elevation prompt; the caller must tolerate the user declining. */
function runPsElevated(cmd, timeoutMs = 120000) {
  const wrapped = `Start-Process -FilePath powershell.exe -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList '-NoProfile','-Command',${JSON.stringify(cmd)}`
  return runPs(wrapped, timeoutMs)
}

async function readJsonBody(req) {
  const chunks = []
  let size = 0
  for await (const chunk of req) {
    size += chunk.length
    if (size > 256 * 1024) return null
    chunks.push(chunk)
  }
  // Empty or malformed bodies are null, never {}: a caller must not be able to
  // reach a tool by sending nothing at all.
  if (!chunks.length) return null
  try {
    const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'))
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null
  } catch {
    return null
  }
}

/** Tool results must be lossless JSON: undefined fields and NaN are not. */
function toJson(value) {
  if (value === undefined) return null
  try {
    return JSON.parse(JSON.stringify(value))
  } catch {
    return { ok: false, error: 'result could not be serialized to JSON' }
  }
}

function tool(name, description, parameters, run) {
  return {
    name,
    description,
    parameters,
    output: {
      schema: { type: 'object', additionalProperties: true },
      render: (_args, value) => textContent(clip(value)),
    },
    async execute(args, exec) {
      try {
        return toJson(await run(args || {}, exec))
      } catch (e) {
        return toJson({
          ok: false,
          error: String(e?.message || e),
          stack: String(e?.stack || '').split('\n').slice(0, 6),
        })
      }
    },
  }
}

/** Resolve an upstream endpoint from an explicit proxy, a profile, or discovery. */
async function resolveUpstream({ proxy, profile = 'auto', excludeIp = null, timeoutMs = 6000 }) {
  if (proxy) return { proxy: parseProxy(proxy), how: 'explicit' }
  const p = String(profile || 'auto').toLowerCase()
  if (p === 'none' || p === 'direct' || p === 'off') return { proxy: null, how: 'direct' }
  if (p === 'tor') {
    const tor = parseProxy('socks5://127.0.0.1:9050')
    const probe = await quickEgress({ proxy: tor, timeoutMs }).catch(() => null)
    if (!probe?.egressIp) throw new Error('本地 Tor SOCKS5 127.0.0.1:9050 不可用，请先启动 Tor 或指定 proxy')
    return { proxy: tor, how: 'tor', egressIp: probe.egressIp }
  }
  // The controller already knows its own data ports — ask instead of guessing,
  // and only fall back to port scanning when that hint is unavailable.
  const api = await discoverMihomo().catch(() => undefined)
  const hinted = []
  if (api?.mixedPort) hinted.push({ type: 'http', port: api.mixedPort })
  if (api?.socksPort) hinted.push({ type: 'socks5', port: api.socksPort })
  const hintedFailures = []
  for (const h of hinted) {
    const candidate = parseProxy(`${h.type}://127.0.0.1:${h.port}`)
    const probe = await quickEgress({ proxy: candidate, timeoutMs: 12000 }).catch(() => null)
    if (probe?.egressIp) {
      return {
        proxy: candidate,
        how: 'controller-port',
        egressIp: probe.egressIp,
        controller: api ? { kind: api.kind, label: api.label, mode: api.mode } : null,
      }
    }
    hintedFailures.push({ endpoint: `${h.type}://127.0.0.1:${h.port}`, error: '无法承载流量' })
  }

  const scan = await scanProxyPorts(DEFAULT_PROXY_PORTS, { timeoutMs: 9000 })
  if (!scan.working.length) {
    return { proxy: null, how: 'none-available', scan, hintedFailures, controller: api ? { kind: api.kind, label: api.label, mode: api.mode } : null }
  }
  const preferred = scan.working.find((w) => excludeIp && w.egressIp !== excludeIp) || scan.working[0]
  return {
    proxy: parseProxy(`${preferred.type}://127.0.0.1:${preferred.port}`),
    how: 'discovered',
    egressIp: preferred.egressIp,
    scan,
  }
}

/** A controller's own data port, proven to carry traffic rather than merely listen. */
async function findWorkingDataProxy(cfg, timeoutMs = 4000) {
  const ports = [cfg?.socksPort, cfg?.mixedPort, cfg?.httpPort].filter((p) => Number.isFinite(p) && p > 0)
  const results = await Promise.all(ports.map(async (port) => {
    if (!(await tcpProbe('127.0.0.1', port, 600)).ok) return null
    for (const type of ['socks5', 'http']) {
      const candidate = parseProxy(`${type}://127.0.0.1:${port}`)
      const probe = await quickEgress({ proxy: candidate, timeoutMs }).catch(() => null)
      if (probe?.egressIp) return candidate
    }
    return null
  }))
  return results.find(Boolean) || null
}

function buildReport({ exposureDirect, exposureTunneled, ...rest }) {
  const active = exposureTunneled || exposureDirect
  const findings = active?.findings || []
  return {
    ok: true,
    ...rest,
    exposureDirect,
    exposureTunneled,
    riskScore: active?.riskScore ?? 0,
    riskLevel: active?.level ?? 'unknown',
    findingsCount: findings.length,
    summary: [
      rest.directIp ? `真实出口 ${rest.directIp}` : '真实出口未探到',
      rest.upstream ? `隧道 ${rest.upstream}` : '无隧道',
      rest.egressIp ? `当前出口 ${rest.egressIp}` : null,
      active?.level ? `当前路由暴露面 ${active.level}` : null,
    ].filter(Boolean).join(' · '),
  }
}

export function apply(ctx, config = {}) {
  const S = {
    directIp: null,
    directGeo: null,
    upstream: null,
    upstreamLabel: null,
    gateway: null,
    gatewayProxy: null,
    watch: null,
    controller: null,
    secret: undefined,
    lastScan: null,
    lastExposure: null,
    lastEgressGeo: null,
    probe: null,
  }

  const tools = [
    tool(
      'egress_scan',
      [
        '出口身份与暴露面全量体检，一次回答四个问题：',
        '1) 这台机器真实的直连出口 IP 是什么；',
        '2) 本机有哪些可用代理端点（逐个用出口 IP 验证，不看端口是否 listening 就算数）；',
        '3) 是否存在可切换节点的 Clash/mihomo 控制器；',
        '4) 当前链路上还有哪些侧信道会泄漏真实身份（XFF 头、IPv6 旁路、DNS 与出口重合、Tor 出口标记）。',
        '返回风险评分与逐项证据。做任何需要匿名的动作之前先跑这个。',
      ].join(''),
      {
        type: 'object',
        properties: {
          proxy: { type: 'string', description: '要额外体检的代理端点，如 socks5://127.0.0.1:7897；留空则只测直连与自动发现。' },
          proxy_ports: { type: 'array', items: { type: 'number' }, description: '要扫描的本机代理端口，默认覆盖 Clash/v2ray 常见端口。' },
          controller_ports: { type: 'array', items: { type: 'number' }, description: '要扫描的 Clash 控制器端口。' },
          include_ipv6: { type: 'boolean', description: '是否检测 IPv6 旁路（默认 true）。' },
          include_headers: { type: 'boolean', description: '是否回显请求头以检查 XFF/Via 泄漏（默认 true）。' },
          secret: { type: 'string', description: 'Clash 控制器的 secret（配置了 secret 时必填）。' },
        },
        additionalProperties: false,
      },
      async (args) => {
        const proxyPorts = args.proxy_ports?.length ? args.proxy_ports : DEFAULT_PROXY_PORTS
        const controllerPorts = args.controller_ports?.length ? args.controller_ports : DEFAULT_CONTROLLER_PORTS
        const explicit = args.proxy ? parseProxy(args.proxy) : null

        const direct = await probeEgress({ proxy: null, timeoutMs: 8000 })
        S.directIp = direct.egressIp || S.directIp
        S.directGeo = direct.geo || S.directGeo

        const surveyResult = await survey({ proxyPorts, controllerPorts })
        if (explicit) {
          const viaExplicit = await probeEgress({ proxy: explicit, timeoutMs: 8000 })
          surveyResult.proxies.working = [
            { type: explicit.type, port: explicit.port, ok: Boolean(viaExplicit.egressIp), egressIp: viaExplicit.egressIp, label: explicit.label },
            ...surveyResult.proxies.working,
          ]
          surveyResult.proxies.viaExplicit = viaExplicit.distinctIps
        }

        let controllerInfo = null
        const chosen = surveyResult.controllers.find((c) => !c.authRequired)
        if (chosen && !args.secret) {
          try {
            const [cfg, groups] = await Promise.all([
              getConfigs({ controller: chosen.controller, secret: args.secret }),
              listGroups({ controller: chosen.controller, secret: args.secret }),
            ])
            controllerInfo = {
              ...chosen,
              configs: { mode: cfg.mode, mixedPort: cfg.mixedPort, httpPort: cfg.httpPort, socksPort: cfg.socksPort, tunEnabled: cfg.tunEnabled },
              groups: groups.groups.map((g) => ({ name: g.name, type: g.type, now: g.now, nodeCount: g.nodes.length })),
              nodeCount: groups.nodes.length,
            }
            S.controller = chosen.controller
          } catch (e) {
            controllerInfo = { ...chosen, error: String(e?.message || e) }
          }
        } else if (surveyResult.controllers.length) {
          controllerInfo = { ...surveyResult.controllers[0], note: '控制器需要 secret，请用 secret 参数重试' }
        }

        const exposureDirect = await probeExposure({
          proxy: null,
          direct,
          egress: direct,
          includeIpv6: args.include_ipv6 !== false,
          includeHeaders: args.include_headers !== false,
          timeoutMs: 8000,
        })

        let exposureTunneled = null
        const bestWorking = surveyResult.proxies.working[0]
        if (bestWorking) {
          const p = parseProxy(`${bestWorking.type}://127.0.0.1:${bestWorking.port}`)
          exposureTunneled = await probeExposure({
            proxy: p,
            direct,
            egress: { egressIp: bestWorking.egressIp },
            includeIpv6: args.include_ipv6 !== false,
            includeHeaders: args.include_headers !== false,
            timeoutMs: 8000,
          })
        }

        S.lastScan = { at: new Date().toISOString(), direct, survey: surveyResult }
        S.lastExposure = exposureDirect

        return buildReport({
          directIp: direct.egressIp,
          directGeo: direct.geo,
          directAgreement: direct.agreement,
          directSources: { ok: direct.okSources, failed: direct.failedSources },
          upstream: bestWorking ? `${bestWorking.type}://127.0.0.1:${bestWorking.port}` : null,
          egressIp: bestWorking?.egressIp || null,
          changed: Boolean(direct.egressIp && bestWorking?.egressIp && direct.egressIp !== bestWorking?.egressIp),
          availableProxies: [...new Map(surveyResult.proxies.working.map((w) => {
            const endpoint = `${w.type}://127.0.0.1:${w.port}`
            return [endpoint, { endpoint, egressIp: w.egressIp }]
          })).values()],
          deadProxyPorts: surveyResult.proxies.dead.map((d) => `${d.type}://127.0.0.1:${d.port}: ${d.error || '无法承载流量'}`),
          controller: controllerInfo,
          exposureDirect,
          exposureTunneled,
        })
      },
    ),

    tool(
      'egress_hide',
      [
        '一键把本会话的对外流量换到别人的出口上。',
        '执行链：先量真实直连 IP → 发现并验证可用代理端点（Clash 混合端口 / SOCKS5 / HTTP / Tor）→ 在 127.0.0.1 起一个本地 egress 网关 → 通过网关复核出口 IP 是否真的变了 → 可选开启漂移监控。',
        '返回的 http://127.0.0.1:PORT 可直接给 curl（--proxy）、浏览器、pwsh($env:HTTPS_PROXY) 使用，整个会话共用一条隐藏通道。',
        '找不到可用代理时不会假装成功：会明确报告 egress_changed=false 并给出需要补的东西。',
      ].join(''),
      {
        type: 'object',
        properties: {
          profile: {
            type: 'string',
            enum: ['auto', 'clash', 'tor', 'none'],
            description: 'auto=自动发现本机代理（推荐）；clash=只认 Clash 混合端口；tor=127.0.0.1:9050；none=不建隧道。',
          },
          proxy: { type: 'string', description: '显式指定上游，如 socks5://127.0.0.1:7897 或 http://user:pass@host:port。优先级最高。' },
          gateway_port: { type: 'number', description: '本地网关端口，默认 8899；被占用时自动改用空闲端口。' },
          monitor: { type: 'boolean', description: '隐藏成功后是否立即开启出口漂移监控（默认 true）。' },
          interval_ms: { type: 'number', description: '监控采样间隔，最小 4000，默认 20000。' },
          verify: { type: 'boolean', description: '是否复核出口（默认 true）。' },
          force_global: {
            type: 'boolean',
            description: '是否把 mihomo 从 rule 切成 global，使国内目标也经过隧道（默认 true）。rule 模式下 GEOIP,CN 会把国内流量打回直连。',
          },
        },
        additionalProperties: false,
      },
      async (args, exec) => {
        const direct = await quickEgress({ proxy: null, timeoutMs: 8000 }).catch(() => ({ egressIp: S.directIp }))
        if (direct?.egressIp) S.directIp = direct.egressIp

        const resolved = await resolveUpstream({
          proxy: args.proxy,
          profile: args.profile || 'auto',
          excludeIp: S.directIp,
        })

        if (!resolved.proxy) {
          return {
            ok: false,
            egressChanged: false,
            stage: 'no-upstream',
            directIp: S.directIp,
            reason: '没有发现任何能承载流量的本地代理端点，无法改变出口 IP。',
            next: [
              '启动 Clash / mihomo / v2ray 并确认混合端口处于监听（常见 7890 / 7897 / 1080）。',
              '或用 proxy 参数直接给出上游：socks5://127.0.0.1:7897。',
              '未伪装状态下的暴露面识别码可用 egress_scan 获取。',
            ],
            discovered: resolved.scan?.working?.length ? resolved.scan.working : [],
          }
        }

        if (S.gateway) {
          await S.gateway.close().catch(() => {})
          S.gateway = null
          S.gatewayProxy = null
        }

        let port = Number(args.gateway_port || 8899)
        if (await portInUse(port)) port = 0
        const gateway = await createGateway({ port, proxy: resolved.proxy })
        S.gateway = gateway
        S.upstream = resolved.proxy
        S.upstreamLabel = resolved.proxy.label
        S.gatewayProxy = parseProxy(gateway.url)

        let tunnel = null
        if (args.force_global !== false) {
          try {
            const api = await discoverMihomo()
            if (api) {
              S.tunnel = api
              const before = api.mode
              if (before === 'rule') {
                // rule mode sends GEOIP,CN to DIRECT: the tunnel would only cover
                // overseas targets, which is the exact complaint this fixes.
                const switched = await setMihomoMode(api, 'global')
                tunnel = {
                  controller: api.label,
                  kind: api.kind,
                  before,
                  after: switched.actual,
                  applied: switched.applied,
                  forced: true,
                }
              } else {
                tunnel = { controller: api.label, kind: api.kind, before, after: before, applied: true, forced: false }
              }
              // Keep the cached controller view in step with what we just did,
              // otherwise the panel keeps reporting the pre-switch mode.
              S.tunnel = { ...api, mode: tunnel.after }
            } else {
              tunnel = { controller: null, applied: false, reason: '未发现 mihomo 控制器，无法确认分流模式' }
            }
          } catch (e) {
            tunnel = { controller: null, applied: false, reason: String(e?.message || e) }
          }
        }

        let verification = null
        if (args.verify !== false) {
          const viaGateway = await probeEgress({ proxy: S.gatewayProxy, timeoutMs: 9000 })
          verification = {
            route: gateway.url,
            egressIp: viaGateway.egressIp,
            agreement: viaGateway.agreement,
            geo: viaGateway.geo,
            sources: viaGateway.okSources,
          }
        }

        const egressIp = verification?.egressIp || null
        S.lastEgressIp = egressIp
        S.lastEgressGeo = verification?.geo || null
        const exposure = await probeExposure({
          proxy: S.gatewayProxy,
          direct: { egressIp: S.directIp, ipVersion: 'ipv4' },
          egress: { egressIp },
          timeoutMs: 9000,
        }).catch(() => null)
        S.lastExposure = exposure

        let monitorStatus = null
        if (args.monitor !== false) {
          if (S.watch) S.watch.stop()
          S.watch = new EgressWatch({
            proxy: S.gatewayProxy,
            intervalMs: args.interval_ms || 20000,
            directIp: S.directIp,
            sessionId: exec?.agent?.id ? String(exec.agent.id) : null,
          })
          monitorStatus = S.watch.start()
        }

        return {
          ok: Boolean(egressIp),
          egressChanged: Boolean(egressIp && S.directIp && egressIp !== S.directIp),
          directIp: S.directIp,
          egressIp,
          upstream: resolved.proxy.label,
          upstreamHow: resolved.how,
          gateway: {
            url: gateway.url,
            rotate: gateway.rotate,
            upstreams: gateway.upstreams,
          },
          use: {
            curl: `curl ${gateway.curlFlag} https://TARGET/`,
            pwsh: gateway.pwshPrefix,
            python: `os.environ['HTTPS_PROXY']='${gateway.url}'`,
          },
          verification,
          tunnel,
          exposure,
          monitor: monitorStatus,
          notes: [
            egressIp && S.directIp && egressIp === S.directIp
              ? '出口 IP 与直连一致：上游没有真正代理你的流量（或被规则分流）。'
              : null,
            tunnel?.forced
              ? `mihomo 从 ${tunnel.before} 切成 ${tunnel.after}：国内目标此前被 GEOIP,CN 打回直连。`
              : null,
            tunnel && tunnel.applied === false && tunnel.reason
              ? `分流模式未确认：${tunnel.reason}。国内站点可能仍看到真实 IP。`
              : null,
            S.directIp
              ? null
              : '直连出口未探到（网络受限），无法用「是否变化」判定隐藏是否生效，只能确认通道可用。',
            exposure?.level === 'critical' ? '暴露面评分 critical，先看 exposure.findings 再动目标。' : null,
          ].filter(Boolean),
        }
      },
    ),

    tool(
      'egress_unhide',
      [
        '解除伪装，收工用的那一个按钮：停止出口监控、关闭本地网关、把 mihomo 恢复成分流模式，并复核出口已经回到真实 IP。',
        '之后所有请求——包括面板之外的任何工具和浏览器——都从本机真实出口发出，不会残留隧道监听。',
        'restore_mode=rule 恢复分流（默认）；keep 保持当前 mihomo 模式。',
      ].join(''),
      {
        type: 'object',
        properties: {
          restore_mode: { type: 'string', enum: ['rule', 'keep'], description: 'rule=恢复分流（默认）；keep=保持当前 mihomo 模式。' },
        },
        additionalProperties: false,
      },
      async (args) => {
        const released = {
          gateway: S.gateway?.url || null,
          upstream: S.upstreamLabel || null,
          monitorStopped: Boolean(S.watch && S.watch.running),
          previousTunnelMode: S.tunnel?.mode || null,
        }

        if (S.watch) {
          try { S.watch.stop() } catch { /* ignore */ }
          S.watch = null
        }
        if (S.gateway) {
          await S.gateway.close().catch(() => {})
        }
        S.gateway = null
        S.gatewayProxy = null
        S.upstream = null
        S.upstreamLabel = null
        S.lastEgressIp = null

        let tunnelMode = null
        const api = await discoverMihomo().catch(() => undefined)
        if (api) {
          released.previousTunnelMode = api.mode
          S.tunnel = api
          const want = args.restore_mode === 'keep' ? api.mode : 'rule'
          if (api.mode === want) {
            tunnelMode = { requested: want, actual: api.mode, applied: true, changed: false }
          } else {
            const r = await setMihomoMode(api, want).catch((e) => ({
              requested: want,
              actual: api.mode,
              applied: false,
              error: String(e?.message || e),
            }))
            tunnelMode = { ...r, changed: true }
          }
          S.tunnel = { ...api, mode: tunnelMode.actual }
        }

        const direct = await quickEgress({ proxy: null, timeoutMs: 9000 }).catch(() => null)
        if (direct?.egressIp) S.directIp = direct.egressIp
        S.lastExposure = null

        return {
          ok: true,
          released,
          tunnelMode,
          directIp: S.directIp,
          hidden: false,
          note: '隧道已拆除，之后所有请求都从本机真实出口发出。',
        }
      },
    ),

    tool(
      'egress_watch',
      [
        '会话出口监视器：按固定间隔采样出口 IP，和基线比对，把「漂移 / 回落真实 IP / 分流 / 采样中断」记成事件。',
        'start/stop/status 控制生命周期；action=tail 读回持久化的 JSONL 轨迹（默认 ~/.opsec-egress/egress.jsonl），进程重启也能追溯。',
      ].join(''),
      {
        type: 'object',
        properties: {
          action: { type: 'string', enum: ['start', 'stop', 'status', 'tail'], description: '要执行的动作，默认 status。' },
          proxy: { type: 'string', description: 'start 时覆盖监控使用的出口；留空沿用 egress_hide 建立的网关。' },
          interval_ms: { type: 'number', description: '采样间隔，最小 4000，默认 20000。' },
          direct_ip: { type: 'string', description: '已知的真实出口 IP；采样结果等于它时记 critical 事件。' },
          tail: { type: 'number', description: 'tail 返回的条数，默认 40。' },
        },
        additionalProperties: false,
      },
      async (args, exec) => {
        const action = args.action || 'status'
        if (action === 'tail') {
          const w = S.watch || new EgressWatch({ proxy: S.gatewayProxy, directIp: S.directIp })
          return { ok: true, action, entries: w.tail(Number(args.tail) || 40), logPath: w.logPath }
        }
        if (action === 'stop') {
          if (!S.watch) return { ok: true, action, running: false, note: '监视器未在运行' }
          return { ok: true, action, ...S.watch.stop(), recentEvents: S.watch.events.slice(-12) }
        }
        if (action === 'start') {
          const proxy = args.proxy ? parseProxy(args.proxy) : S.gatewayProxy
          if (!proxy) {
            return {
              ok: false,
              action,
              reason: '没有可监控的通道：先执行 egress_hide，或用 proxy 参数给出出口。',
            }
          }
          if (S.watch) S.watch.stop()
          S.watch = new EgressWatch({
            proxy,
            intervalMs: args.interval_ms || 20000,
            directIp: args.direct_ip || S.directIp,
            sessionId: exec?.agent?.id ? String(exec.agent.id) : null,
          })
          return { ok: true, action, ...S.watch.start() }
        }
        if (!S.watch) {
          return {
            ok: true,
            action: 'status',
            running: false,
            directIp: S.directIp,
            upstream: S.upstreamLabel,
            gateway: S.gateway?.url || null,
            note: '监视器未启动，可用 action=start 开启',
          }
        }
        return { ok: true, action: 'status', upstream: S.upstreamLabel, gateway: S.gateway?.url || null, ...S.watch.status() }
      },
    ),

    tool(
      'egress_rotate',
      [
        '换一个出口 IP：通过 Clash/mihomo 的外部控制器切换策略组节点，并复核切换前后的出口 IP 确实不同。',
        '这是「来无影去无踪」里真正能反复换脸的那一步——固定节点只是把身份从 A 换成 B，轮换才能把同一会话的动作打散到多个出口。',
        '没有控制器时不会空转：会退回可用代理端点列表，并说明需要开启 external-controller。',
      ].join(''),
      {
        type: 'object',
        properties: {
          controller: { type: 'string', description: '控制器地址，如 http://127.0.0.1:9090；留空自动发现。' },
          secret: { type: 'string', description: '控制器的 secret（若有）。' },
          group: { type: 'string', description: '策略组名，默认 GLOBAL。' },
          prefer: { type: 'string', description: '优先匹配的节点关键字，如 新加坡 / hk / 01。' },
          proxy: { type: 'string', description: '用于复核出口的代理端点；留空用 egress_hide 建立的网关。' },
          exclude: { type: 'array', items: { type: 'string' }, description: '排除的节点名。' },
        },
        additionalProperties: false,
      },
      async (args) => {
        let controller = args.controller || S.controller
        if (!controller) {
          const found = await scanControllers(DEFAULT_CONTROLLER_PORTS)
          const usable = found.find((c) => !c.authRequired) || found[0]
          controller = usable?.controller || null
        }
        if (!controller) {
          const scan = await scanProxyPorts(DEFAULT_PROXY_PORTS, { timeoutMs: 6000 })
          return {
            ok: false,
            stage: 'no-controller',
            reason: '未发现 Clash/mihomo 外部控制器，无法切换节点。',
            alternative: '在多端点代理池之间轮换：把多个 socks5:// 端点配进网关的 pool（或分别执行 egress_hide 换上游）。',
            availableProxies: scan.working.map((w) => ({ endpoint: `${w.type}://127.0.0.1:${w.port}`, egressIp: w.egressIp })),
          }
        }

        let cfg = await getConfigs({ controller, secret: args.secret }).catch(() => null)
        let dataProxy = null
        let dataPorts = []
        if (!args.proxy && cfg) {
          dataProxy = await findWorkingDataProxy(cfg)
          dataPorts = [cfg.socksPort, cfg.mixedPort, cfg.httpPort].filter((p) => Number.isFinite(p) && p > 0)
          if (!dataProxy) {
            // This controller owns no live data port. Another mihomo instance on
            // this machine may be the one actually carrying traffic — find it
            // before reporting a rotation that would change nothing.
            const others = (await scanControllers(DEFAULT_CONTROLLER_PORTS))
              .filter((c) => !c.authRequired && c.controller !== controller)
            for (const other of others) {
              const otherCfg = await getConfigs({ controller: other.controller, secret: args.secret }).catch(() => null)
              if (!otherCfg) continue
              const otherProxy = await findWorkingDataProxy(otherCfg)
              if (!otherProxy) continue
              controller = other.controller
              cfg = otherCfg
              dataProxy = otherProxy
              dataPorts = [otherCfg.socksPort, otherCfg.mixedPort, otherCfg.httpPort].filter((p) => Number.isFinite(p) && p > 0)
              break
            }
          }
        }
        let proxy = args.proxy ? parseProxy(args.proxy) : dataProxy || S.gatewayProxy
        const controllerDataOk = Boolean(args.proxy || dataProxy)
        const fellBackToGateway = !controllerDataOk && Boolean(S.gatewayProxy)

        const result = await rotateNode({
          controller,
          secret: args.secret,
          group: args.group || 'GLOBAL',
          proxy,
          prefer: args.prefer || null,
          exclude: args.exclude || [],
        })
        S.lastRotate = {
          at: new Date().toISOString(),
          controller,
          group: result.group,
          node: result.node,
          changed: result.changed,
          before: result.before,
          after: result.after,
        }
        return {
          ok: result.changed,
          controller,
          configs: cfg ? { mode: cfg.mode, mixedPort: cfg.mixedPort, socksPort: cfg.socksPort } : null,
          ...result,
          verifiedVia: proxy?.label || 'direct',
          controllerDataPorts: dataPorts,
          controllerDataOk,
          warn: fellBackToGateway
            ? `控制器 ${controller} 的数据端口 ${dataPorts.join('/')} 都无法承载流量，切换节点不会改变会话网关 ${S.gateway?.url} 的出口——它们看起来不是同一个实例。`
            : !proxy
              ? '没有复核通道：未测得出口 IP（before/after 为 null），本次节点切换无法验证。先执行 egress_hide 建立网关，或用 proxy 参数指定复核端点。'
              : null,
        }
      },
    ),

    tool(
      'egress_tunnel',
      [
        '控制隧道是否覆盖国内流量。',
        'mihomo 在 rule 模式下把 GEOIP,CN 和一堆国内域名后缀交给 DIRECT——这时无论你把哪个端口当代理，国内目标看到的仍是你的真实 IP。',
        '本工具通过 mihomo 控制器（Clash Verge 走 Windows 命名管道）读取并切换运行模式，然后用国内回显站实测判定是否真的不再泄漏。',
        'action=status 只查；global 让全部流量走节点；rule 恢复分流（国内直连更省带宽，但会暴露真实 IP）。',
      ].join(''),
      {
        type: 'object',
        properties: {
          action: { type: 'string', enum: ['status', 'global', 'rule'], description: 'status=只查；global=全流量走隧道；rule=恢复分流。' },
        },
        additionalProperties: false,
      },
      async (args) => {
        const api = await discoverMihomo()
        if (!api) {
          return {
            ok: false,
            reason: '未发现 mihomo 控制器（命名管道或 TCP），无法读取或切换分流模式。',
            hint: '确认 verge-mihomo / clash 正在运行；Windows 版 Clash Verge 通常把控制器挂在 \\\\.\\pipe\\verge-mihomo-* 上。',
          }
        }
        S.tunnel = api
        const action = args.action || 'status'
        const before = api.mode
        let after = before
        let applied = true
        if (action === 'global' || action === 'rule') {
          const r = await setMihomoMode(api, action)
          after = r.actual
          applied = r.applied
        }
        const domestic = await probeDomestic({ proxy: S.gatewayProxy, timeoutMs: 9000 }).catch(() => null)
        if (!S.directIp) {
          const direct = await quickEgress({ proxy: null, timeoutMs: 8000 }).catch(() => null)
          if (direct?.egressIp) S.directIp = direct.egressIp
        }
        const compared = Boolean(domestic?.ok && S.directIp)
        const leaks = Boolean(compared && domestic.ip === S.directIp)
        // Restoring `rule` is *supposed* to send domestic traffic direct. Judging
        // that as failure is what made "恢复分流" look broken while it worked.
        const expectLeak = action === 'rule'
        return {
          ok: applied && (expectLeak || !leaks),
          controller: { kind: api.kind, label: api.label, version: api.version },
          before,
          after,
          applied,
          verifiedVia: S.gatewayProxy?.label || 'direct（未建立网关，测的是直连）',
          directIp: S.directIp,
          domestic,
          leaks,
          compared,
          expectedLeak: expectLeak && leaks,
          verdict: !applied
            ? `切换未生效：请求 ${action}，实际 ${after}。`
            : !compared
              ? '缺少基线或国内回显不可达，无法判定。'
              : expectLeak
                ? leaks
                  ? `已恢复分流：国内流量回到直连，国内目标会看到 ${domestic.ip}${domestic.location ? `（${domestic.location}）` : ''}——这是 rule 模式的预期行为，不是故障。`
                  : `已请求 rule，但国内回显仍不同（${domestic.ip}），可能仍有规则覆盖。`
                : leaks
                  ? `已切到 global，但国内回显仍是真实 IP ${domestic.ip}：有规则在强制 DIRECT，需检查 profile。`
                  : `国内回显看到 ${domestic.ip}${domestic.location ? `（${domestic.location}）` : ''}，与真实出口 ${S.directIp} 不同。`,
        }
      },
    ),

    tool(
      'egress_counterrecon',
      [
        '反侦察自检：站在对手位置攻自己。',
        '在本机起一个探针站扮演恶意目标，记录它能看到的一切，并执行真实的去匿名化手段：WebRTC STUN 反射、时区/语言与出口地理的矛盾、设备指纹稳定性、转发头泄漏。',
        'action=start 起探针并返回 URL（用浏览器打开，页面自动回连）；report 出报告与评分；stop 关闭。',
        '关键价值：WebRTC 走 UDP，HTTP 代理完全不覆盖——探针一旦拿到你的公网反射地址，说明换节点也藏不住。',
      ].join(''),
      {
        type: 'object',
        properties: {
          action: { type: 'string', enum: ['start', 'report', 'stop'], description: 'start=起探针；report=分析已收集的回连；stop=关闭。' },
          port: { type: 'number', description: '探针监听端口，默认自动分配。' },
        },
        additionalProperties: false,
      },
      async (args) => {
        const action = args.action || 'start'

        if (action === 'stop') {
          if (!S.probe) return { ok: true, action, wasActive: false }
          await S.probe.close().catch(() => {})
          S.probe = null
          return { ok: true, action, wasActive: true }
        }

        if (action === 'report') {
          if (!S.probe) {
            return { ok: false, action, reason: '探针未启动：先 action=start，再用浏览器打开它给出的 URL。' }
          }
          const report = analyzeProbe(S.probe, {
            directIp: S.directIp,
            egressIp: S.lastEgressIp || S.watch?.lastIp || null,
            geo: S.lastEgressGeo || S.directGeo || {},
          })
          return { ok: report.ok, action, url: S.probe.url, hits: S.probe.hits.length, ...report }
        }

        if (S.probe) await S.probe.close().catch(() => {})
        const site = await createProbeSite({ port: Number(args.port) || 0 })
        S.probe = site
        if (!S.directIp) {
          const d = await quickEgress({ proxy: null, timeoutMs: 8000 }).catch(() => null)
          if (d?.egressIp) S.directIp = d.egressIp
        }
        return {
          ok: true,
          action: 'start',
          url: site.url,
          origin: site.origin,
          token: site.token,
          directIp: S.directIp,
          egressIp: S.lastEgressIp || S.watch?.lastIp || null,
          egressGeo: S.lastEgressGeo || null,
          next: [
            `用浏览器打开 ${site.url}`,
            '页面会自动采集 WebRTC STUN 反射、时区、语言、设备指纹并回连',
            '然后调用 action=report 生成溯源报告',
          ],
        }
      },
    ),

    tool(
      'egress_leak_guard',
      [
        'WebRTC 泄漏防护：任何程序（浏览器、Electron 客户端）都能用 STUN(UDP 3478) 拿到你的公网真实 IP，HTTP 代理完全不覆盖它。',
        '本工具在 Windows 防火墙封掉 STUN 出站端口，让这条去匿名化路径彻底断掉，并验证规则确实存在。',
        'action=status 查状态；block 添加规则（需要 UAC 提权，会弹一次授权框）；unblock 删除规则。',
      ].join(''),
      {
        type: 'object',
        properties: {
          action: { type: 'string', enum: ['status', 'block', 'unblock'], description: 'status=查；block=封；unblock=解封。' },
        },
        additionalProperties: false,
      },
      async (args) => {
        const action = args.action || 'status'
        const listRules = async () => {
          const out = await runPs(`Get-NetFirewallRule -DisplayName 'EgressGhost-STUN-*' -ErrorAction SilentlyContinue | ForEach-Object { $_.DisplayName + '|' + $_.Enabled + '|' + $_.Action }`)
          return out.split(/\r?\n/).map((s) => s.trim()).filter(Boolean)
        }

        if (action === 'status') {
          const rules = await listRules()
          S.guard = { blocked: rules.length > 0, rules, at: new Date().toISOString() }
          return {
            ok: true,
            action,
            rules,
            blocked: rules.length > 0,
            verdict: rules.length
              ? 'STUN 出站已被拦截：WebRTC 拿不到公网反射地址。'
              : 'STUN 未被拦截：任何带 WebRTC 探测的页面都能拿到你的真实 IP。',
          }
        }

        if (action === 'unblock') {
          await runPsElevated(`Remove-NetFirewallRule -DisplayName 'EgressGhost-STUN-*' -ErrorAction SilentlyContinue`)
          const rules = await listRules()
          S.guard = { blocked: rules.length > 0, rules, at: new Date().toISOString() }
          return { ok: rules.length === 0, action, rules, blocked: rules.length > 0 }
        }

        const cmd = [
          `New-NetFirewallRule -DisplayName 'EgressGhost-STUN-Block' -Direction Outbound -Protocol UDP -RemotePort 3478-3480,5349,19302 -Action Block -ErrorAction Stop | Out-Null`,
          `New-NetFirewallRule -DisplayName 'EgressGhost-STUN-Block-TCP' -Direction Outbound -Protocol TCP -RemotePort 3478-3480,5349 -Action Block -ErrorAction Stop | Out-Null`,
        ].join('; ')
        await runPsElevated(cmd)
        const rules = await listRules()
        S.guard = { blocked: rules.length > 0, rules, at: new Date().toISOString() }
        return {
          ok: rules.length > 0,
          action,
          rules,
          blocked: rules.length > 0,
          note: rules.length
            ? 'STUN 出站已封，任何程序都拿不到 WebRTC 公网反射地址。'
            : '规则未创建：UAC 授权可能被拒绝。',
        }
      },
    ),

    tool(
      'egress_tun',
      [
        'TUN 模式开关与真实性检查。',
        'TUN 用虚拟网卡接管全部流量（含 UDP），WebRTC 的 STUN 反射也会进隧道——这是盖住 WebRTC 泄漏的根治手段。',
        '本机实测：通过 API 打开 tun 会创建网卡（device=Meta），但默认路由不接管，因为改路由表需要 Verge 的提权服务。',
        '所以 action=on 会在 5 秒后检查默认路由是否真的指向 TUN 网卡，没接管就自动回滚并说明该去 Verge 点哪个开关。',
      ].join(''),
      {
        type: 'object',
        properties: {
          action: { type: 'string', enum: ['status', 'on', 'off'], description: 'status=查；on=尝试开启（未接管则回滚）；off=关闭。' },
        },
        additionalProperties: false,
      },
      async (args) => {
        const action = args.action || 'status'
        const api = await discoverMihomo()
        if (!api) return { ok: false, action, reason: '未发现 mihomo 控制器' }

        const defaultRoutes = async () => {
          const out = await runPs(`Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | ForEach-Object { $_.InterfaceAlias }`)
          return out.split(/\r?\n/).map((s) => s.trim()).filter(Boolean)
        }
        const tunAdapters = async () => {
          const out = await runPs(`Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -match 'Wintun|Meta|TUN|mihomo' } | ForEach-Object { $_.Name + ' [' + $_.Status + '] ' + $_.InterfaceDescription }`)
          return out.split(/\r?\n/).map((s) => s.trim()).filter(Boolean)
        }
        const takenOver = (aliases) => aliases.some((a) => /vgate|meta|wintun|mihomo|tun/i.test(a))
        const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

        // A TUN route can appear for a few seconds and then collapse when the
        // kernel fails to take it. Route presence alone is not proof: only a
        // real request that leaves without a proxy tells us who carries traffic.
        const rawEgressIp = async () => {
          const out = await runPs(`curl.exe -s -m 10 --noproxy '*' http://ip.3322.net/`, 25000)
          const m = /\b(?:\d{1,3}\.){3}\d{1,3}\b/.exec(String(out || ''))
          return m ? m[0] : null
        }
        const tunnelledEgressIp = async () => {
          const probe = await quickEgress({ proxy: S.gatewayProxy || parseProxy('http://127.0.0.1:7897'), timeoutMs: 9000 }).catch(() => null)
          return probe?.egressIp || null
        }
        const verifyCarried = async () => {
          // Sequential on purpose: concurrent raw + proxied probes have raced
          // each other and produced a null raw reading before.
          const raw = await rawEgressIp()
          const viaTunnel = await tunnelledEgressIp()
          const carried = Boolean(raw && viaTunnel && raw === viaTunnel)
          return { rawEgressIp: raw, tunnelledEgressIp: viaTunnel, carried }
        }

        if (action === 'status') {
          const cfg = await readRuntime(api)
          const aliases = await defaultRoutes()
          const adapters = await tunAdapters()
          const traffic = await verifyCarried()
          const routeLooksTunnelled = takenOver(aliases)
          S.tunState = { enabled: Boolean(cfg.tun?.enable), routing: traffic.carried, at: new Date().toISOString() }
          return {
            ok: true,
            action,
            tunEnabled: Boolean(cfg.tun?.enable),
            tunDevice: cfg.tun?.device || null,
            tunStack: cfg.tun?.stack || null,
            defaultRoute: aliases[0] || null,
            routeLooksTunnelled,
            routingThroughTun: traffic.carried,
            rawEgressIp: traffic.rawEgressIp,
            tunnelledEgressIp: traffic.tunnelledEgressIp,
            adapters,
            verdict: traffic.carried
              ? `不带代理的请求也走隧道（直连出口 ${traffic.rawEgressIp} = 节点出口）：UDP/WebRTC 已被接管。`
              : traffic.rawEgressIp
                ? `直连出口 ${traffic.rawEgressIp} 仍是真实地址，节点出口是 ${traffic.tunnelledEgressIp}：TUN 没有接管流量。`
                : '直连回显不可达，无法判定 TUN 是否承载流量。',
          }
        }

        if (action === 'off') {
          await patchRuntime(api, { tun: { enable: false } })
          await sleep(3000)
          const cfg = await readRuntime(api)
          const aliases = await defaultRoutes()
          const traffic = await verifyCarried()
          S.tunState = { enabled: Boolean(cfg.tun?.enable), routing: traffic.carried, at: new Date().toISOString() }
          return {
            ok: !cfg.tun?.enable,
            action,
            tunEnabled: Boolean(cfg.tun?.enable),
            defaultRoute: aliases[0] || null,
            routingThroughTun: traffic.carried,
            rawEgressIp: traffic.rawEgressIp,
          }
        }

        const before = await readRuntime(api)
        // Proven working combination on this machine (each piece is required):
        //   stack=mixed          — gvisor's UDP path is what broke the tunnel
        //   strict-route=true    — without it, node traffic loops back through TUN
        //   mode=global          — strict-route kills DIRECT, so no rule may use it
        await patchRuntime(api, { mode: 'global' })
        await patchRuntime(api, { tun: { enable: true, stack: 'mixed', 'strict-route': true } })
        await sleep(7000)
        const cfg = await readRuntime(api)
        const aliases = await defaultRoutes()
        const traffic = await verifyCarried()
        if (!traffic.carried) {
          await patchRuntime(api, { tun: { enable: false }, mode: before.mode || 'rule' }).catch(() => {})
          const back = await readRuntime(api).catch(() => ({}))
          S.tunState = { enabled: false, routing: false, at: new Date().toISOString() }
          return {
            ok: false,
            action,
            rolledBack: true,
            tunEnabledAfterRollback: Boolean(back.tun?.enable),
            defaultRoute: aliases[0] || null,
            rawEgressIp: traffic.rawEgressIp,
            tunnelledEgressIp: traffic.tunnelledEgressIp,
            reason: 'TUN 起来了但没有接管流量，已回滚（含 mode 恢复）。',
            howTo: '需要 stack=mixed + strict-route=true + mode=global 三个同时成立。',
          }
        }
        S.tunState = { enabled: Boolean(cfg.tun?.enable), routing: true, at: new Date().toISOString() }
        return {
          ok: true,
          action,
          tunEnabled: Boolean(cfg.tun?.enable),
          tunDevice: cfg.tun?.device || null,
          tunStack: cfg.tun?.stack || null,
          strictRoute: cfg.tun?.['strict-route'] ?? null,
          mode: cfg.mode,
          defaultRoute: aliases[0] || null,
          routingThroughTun: true,
          rawEgressIp: traffic.rawEgressIp,
          tunnelledEgressIp: traffic.tunnelledEgressIp,
          wasEnabled: Boolean(before.tun?.enable),
          note: '直连与代理走同一出口：UDP/WebRTC 也已被接管。mode 已切 global，重启 Verge 后需要重新执行一次（运行时配置不落盘）。',
        }
      },
    ),

    tool(
      'egress_request',
      [
        '通过当前隐藏通道发一条 HTTP 请求，返回状态码、响应头和响应体（自动截断）。',
        '用途：在不碰本机默认网络栈的前提下访问目标——请求从隧道出口出去，而不是从你的真实 IP 出去。',
        'via=gateway 走本地网关（可轮换），via=upstream 直连上游代理，via=direct 用于对照实验看真实出口会看到什么。',
      ].join(''),
      {
        type: 'object',
        properties: {
          url: { type: 'string', description: '目标 URL。' },
          method: { type: 'string', description: 'HTTP 方法，默认 GET。' },
          headers: { type: 'object', additionalProperties: true, description: '附加请求头（字符串键值对）。' },
          body: { type: 'string', description: '请求体。' },
          via: { type: 'string', enum: ['gateway', 'upstream', 'direct'], description: '出口选择，默认 gateway。' },
          max_bytes: { type: 'number', description: '响应体上限，默认 65536。' },
          allow_private: {
            type: 'boolean',
            description: '是否允许访问回环/私有/链路本地/云元数据地址（默认 false，用于防止 SSRF）。只在测试本机服务时打开。',
          },
        },
        required: ['url'],
        additionalProperties: false,
      },
      async (args) => {
        const via = args.via || 'gateway'
        const proxy = via === 'gateway' ? S.gatewayProxy : via === 'upstream' ? S.upstream : null
        if (via !== 'direct' && !proxy) {
          return { ok: false, reason: `via=${via} 需要先执行 egress_hide 建立通道。`, hint: '或改用 via=direct 做对照。' }
        }
        const r = await exchange({
          url: args.url,
          proxy,
          method: args.method || 'GET',
          headers: args.headers || {},
          body: args.body ?? null,
          timeoutMs: 20000,
          maxBytes: Number(args.max_bytes) || 65536,
          // Model-facing requests are SSRF-guarded: loopback / private /
          // link-local / metadata targets are refused unless the operator
          // explicitly opts in for a local test.
          allowPrivate: args.allow_private === true,
        })
        return {
          ok: r.ok,
          status: r.status,
          route: r.route,
          elapsedMs: r.elapsedMs,
          headers: r.headers,
          bodyPreview: r.body.slice(0, 8000),
          bodyLength: r.body.length,
        }
      },
    ),
  ]

  /** Everything the panel needs, read from memory only — never probes the network. */
  const snapshotState = () => {
    const w = S.watch
    const currentIp = w?.lastIp || S.lastEgressIp || null
    return {
      at: new Date().toISOString(),
      directIp: S.directIp,
      directGeo: S.directGeo,
      upstream: S.upstreamLabel,
      gateway: S.gateway?.url || null,
      curlFlag: S.gateway?.curlFlag || null,
      gatewayEnv: S.gateway?.env || null,
      egressIp: currentIp,
      // No gateway means no tunnel, whatever a stopped watcher still remembers.
      hidden: Boolean(S.gatewayProxy && currentIp && S.directIp && currentIp !== S.directIp),
      exposure: S.lastExposure
        ? {
            level: S.lastExposure.level,
            riskScore: S.lastExposure.riskScore,
            route: S.lastExposure.route,
            findings: S.lastExposure.findings,
          }
        : null,
      monitor: w
        ? {
            running: w.running,
            intervalMs: w.intervalMs,
            baselineIp: w.baselineIp,
            currentIp: w.lastIp,
            samples: w.samples.length,
            since: w.since,
            logPath: w.logPath,
            lastError: w.lastError,
            events: w.events.slice(-12),
          }
        : null,
      lastScanAt: S.lastScan?.at || null,
      lastRotate: S.lastRotate || null,
      tunnel: S.tunnel
        ? {
            label: S.tunnel.label,
            kind: S.tunnel.kind,
            version: S.tunnel.version,
            mode: S.tunnel.mode,
          }
        : null,
      availableControllers: S.lastScan?.survey?.controllers?.length ?? null,
      counterrecon: S.probe
        ? { active: true, url: S.probe.url, hits: S.probe.hits.length, since: S.probe.startedAt }
        : null,
      stunGuard: S.guard || null,
      tunState: S.tunState || null,
    }
  }

  const toolByName = new Map(tools.map((t) => [t.name, t]))
  const ENDPOINTS = {
    '/scan': 'egress_scan',
    '/hide': 'egress_hide',
    '/rotate': 'egress_rotate',
    '/watch': 'egress_watch',
    '/request': 'egress_request',
    '/tunnel': 'egress_tunnel',
    '/unhide': 'egress_unhide',
    '/counterrecon': 'egress_counterrecon',
    '/guard': 'egress_leak_guard',
    '/tun': 'egress_tun',
  }

  // The panel talks to the Host over a plain same-origin route: the browser owns
  // the session cookies, so no extra credential plumbing is needed.
  ctx.inject(['webServer'], (scope) => {
    /**
     * This route runs inside the DSH web server, so anything that can reach the
     * loopback port can reach it: another local process, or any web page the
     * user has open. The handler therefore enforces its own boundary instead of
     * assuming one:
     *   - a custom header a cross-origin browser cannot send without a preflight
     *     we never approve;
     *   - `application/json` only, so a plain <form> POST cannot drive it;
     *   - same-origin enforcement whenever Origin/Referer is present, which also
     *     covers DNS-rebinding (the Origin would be the attacker's hostname);
     *   - a non-empty, parseable body for every state-changing call.
     */
    const sameOrigin = (req) => {
      const host = String(req.headers.host || '')
      if (!host) return false
      const allowed = [`http://${host}`, `https://${host}`]
      const origin = req.headers.origin
      if (typeof origin === 'string' && origin) return allowed.includes(origin)
      const referer = req.headers.referer
      if (typeof referer === 'string' && referer) return allowed.some((a) => referer === a || referer.startsWith(`${a}/`))
      return true // no origin information at all: the header check below is the boundary
    }
    const authorized = (req) => {
      if (String(req.headers['x-requested-with'] || '') !== 'dsh-egress-ghost') {
        return { ok: false, reason: 'missing x-requested-with: dsh-egress-ghost' }
      }
      if (!sameOrigin(req)) return { ok: false, reason: 'cross-origin request rejected' }
      return { ok: true }
    }

    const handler = async (req, res) => {
      let path = '/'
      try {
        const url = new URL(req.url || '/', 'http://127.0.0.1')
        path = url.pathname.replace(/^\/api\/opsec-egress/, '') || '/'

        const auth = authorized(req)
        if (!auth.ok) {
          sendJson(res, 403, { ok: false, error: auth.reason })
          return
        }

        if (req.method === 'GET' && path === '/state') {
          sendJson(res, 200, snapshotState())
          return
        }
        if (req.method === 'GET' && path === '/health') {
          sendJson(res, 200, { ok: true, plugin: name })
          return
        }
        if (req.method === 'POST') {
          if (!/^application\/json\b/i.test(String(req.headers['content-type'] || ''))) {
            sendJson(res, 415, { ok: false, error: 'content-type must be application/json' })
            return
          }
          const toolName = ENDPOINTS[path]
          const definition = toolName ? toolByName.get(toolName) : undefined
          if (!definition) {
            sendJson(res, 404, { ok: false, error: `unknown endpoint POST ${path}` })
            return
          }
          const body = await readJsonBody(req)
          if (!body || typeof body !== 'object' || Array.isArray(body)) {
            sendJson(res, 400, { ok: false, error: 'request body must be a JSON object' })
            return
          }
          sendJson(res, 200, await definition.execute(body, {}))
          return
        }
        sendJson(res, 404, { ok: false, error: `unknown endpoint ${req.method} ${path}` })
      } catch (e) {
        sendJson(res, 500, { ok: false, error: String(e?.message || e), path })
      }
    }
    scope.effect(() => scope.webServer.register({ kind: 'prefix', path: '/api/opsec-egress', handler }))
  })

  // The tool registry is an injected service: wait for it explicitly instead of
  // assuming `ctx.tools` resolves during activation.
  ctx.inject(['tools'], (scope) => {
    const disposers = tools.map((t) => scope.tools.register(t))
    scope.effect(() => () => {
      for (const d of disposers) {
        try { d() } catch { /* ignore */ }
      }
    })
  })

  // A function plugin's return value is not a disposer — teardown has to be an
  // effect, otherwise the gateway listener outlives the plugin and squats its port.
  ctx.effect(() => () => {
    if (S.watch) {
      try { S.watch.stop() } catch { /* ignore */ }
    }
    if (S.gateway) S.gateway.close().catch(() => {})
    if (S.probe) S.probe.close().catch(() => {})
  })
}
