/**
 * Clash / mihomo discovery and node control.
 *
 * Two independent surfaces:
 *   - mixed / socks / http proxy ports: what traffic actually exits through
 *   - the external controller (REST): lets us list nodes and switch the exit,
 *     which is how one click actually changes the egress IP instead of hiding it
 *     behind a single fixed node.
 */
import { exchange, tcpProbe, parseProxy } from './net.js'
import { quickEgress } from './probe.js'

export const DEFAULT_PROXY_PORTS = [7890, 7891, 7897, 7898, 1080, 1081, 10808, 10809, 2080, 6152, 8889, 17897, 17898, 17899, 2081]
export const DEFAULT_CONTROLLER_PORTS = [9090, 9097, 6170, 9283, 19097, 5335, 23856, 9091]

const ECHO = 'https://api.ipify.org?format=json'

async function poolMap(items, limit, fn) {
  const out = new Array(items.length)
  let i = 0
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (true) {
      const idx = i++
      if (idx >= items.length) return
      out[idx] = await fn(items[idx], idx)
    }
  })
  await Promise.all(workers)
  return out
}

/**
 * Find loopback proxies that actually carry traffic, verified by egress IP.
 * A port that accepts TCP but cannot reach the echo service is reported dead.
 */
export async function scanProxyPorts(ports = DEFAULT_PROXY_PORTS, { timeoutMs = 6000, probeUrl = ECHO } = {}) {
  const candidates = []
  for (const port of ports) {
    candidates.push({ port, type: 'http' }, { port, type: 'socks5' })
  }
  const alive = await poolMap(candidates, 10, async (c) => {
    const tcp = await tcpProbe('127.0.0.1', c.port, 900)
    if (!tcp.ok) return null
    return c
  })
  const reachable = alive.filter(Boolean)
  const tested = await poolMap(reachable, 6, async (c) => {
    const proxy = parseProxy(`${c.type}://127.0.0.1:${c.port}`)
    try {
      const r = await exchange({ url: probeUrl, proxy, timeoutMs, maxBytes: 8192 })
      let ip = null
      try { ip = JSON.parse(r.body)?.ip || null } catch { ip = null }
      return { ...c, ok: Boolean(ip), egressIp: ip, status: r.status, ms: r.elapsedMs }
    } catch (e) {
      return { ...c, ok: false, error: String(e?.message || e) }
    }
  })
  return {
    open: reachable.map((c) => `${c.type}://127.0.0.1:${c.port}`),
    working: tested.filter((t) => t.ok),
    dead: tested.filter((t) => !t.ok),
  }
}

/** Identify Clash-family external controllers and read their effective ports. */
export async function scanControllers(ports = DEFAULT_CONTROLLER_PORTS, { timeoutMs = 1200 } = {}) {
  const found = []
  await poolMap(ports, 10, async (port) => {
    const base = `http://127.0.0.1:${port}`
    try {
      const res = await fetch(`${base}/version`, { signal: AbortSignal.timeout(timeoutMs) })
      if (!res.ok) return
      const body = await res.text()
      let json = null
      try { json = JSON.parse(body) } catch { json = null }
      if (!json || !(json.version || json.meta !== undefined)) return
      const entry = { controller: base, port, version: json.version || null, meta: Boolean(json.meta), authRequired: false }
      found.push(entry)
    } catch {
      /* not a controller */
    }
  })
  // A secret-protected controller answers 401 — still worth reporting.
  for (const port of ports) {
    if (found.some((f) => f.port === port)) continue
    try {
      const res = await fetch(`http://127.0.0.1:${port}/version`, { signal: AbortSignal.timeout(timeoutMs) })
      if (res.status === 401 || res.status === 403) {
        found.push({ controller: `http://127.0.0.1:${port}`, port, version: null, authRequired: true })
      }
    } catch {
      /* closed */
    }
  }
  return found
}

const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', 'localhost'])
const CONTROLLER_PORTS = new Set([9090, 9091, 9093, 9095, 9097, 9099, 6170, 9283, 19097, 23856])

/**
 * A controller is a privileged local endpoint, never an arbitrary URL: refuse
 * anything that is not loopback on a known mihomo controller port, so the
 * value cannot be turned into an SSRF primitive or pointed at a remote host.
 */
function assertControllerTarget(raw) {
  let u
  try {
    u = new URL(String(raw))
  } catch {
    throw new Error('控制器地址无法解析')
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    throw new Error(`控制器协议不被允许: ${u.protocol}`)
  }
  const host = u.hostname.replace(/^\[|\]$/g, '')
  if (!LOOPBACK_HOSTS.has(host)) {
    throw new Error(`控制器必须是回环地址，已拒绝 ${host}`)
  }
  const port = Number(u.port || (u.protocol === 'https:' ? 443 : 80))
  if (!CONTROLLER_PORTS.has(port)) {
    throw new Error(`控制器端口不在允许列表内: ${port}`)
  }
  return { origin: `${u.protocol}//${u.host}` }
}

async function api(controller, path, { method = 'GET', body, secret, timeoutMs = 4000 } = {}) {
  const { origin } = assertControllerTarget(controller)
  if (!/^\/[A-Za-z0-9._~!$&'()*+,;=:@%\-/]*$/.test(path)) {
    throw new Error('控制器路径非法')
  }
  const headers = {}
  if (secret) headers.Authorization = `Bearer ${secret}`
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  const res = await fetch(`${origin}${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    // Never follow a redirect: a redirected request would leave the validated
    // loopback origin without being re-checked.
    redirect: 'manual',
    signal: AbortSignal.timeout(timeoutMs),
  })
  const text = await res.text()
  let json = null
  try { json = text ? JSON.parse(text) : null } catch { json = null }
  // Status only: echoing the remote body into an error message reflects
  // attacker-influenced content back to the caller.
  if (!res.ok) throw new Error(`controller ${path} -> ${res.status}`)
  return json
}

export async function getConfigs({ controller, secret }) {
  const c = await api(controller, '/configs', { secret })
  return {
    mode: c?.mode,
    mixedPort: c?.['mixed-port'],
    httpPort: c?.port,
    socksPort: c?.['socks-port'],
    tunEnabled: Boolean(c?.tun?.enable),
    raw: c,
  }
}

/** Groups worth switching, with their current selection. */
export async function listGroups({ controller, secret }) {
  const data = await api(controller, '/proxies', { secret })
  const proxies = data?.proxies || {}
  const groups = []
  for (const [name, v] of Object.entries(proxies)) {
    if (!['Selector', 'URLTest', 'Fallback', 'LoadBalance', 'Relay'].includes(v.type)) continue
    groups.push({ name, type: v.type, now: v.now, nodes: v.all || [] })
  }
  const nodes = Object.entries(proxies)
    .filter(([, v]) => !['Selector', 'URLTest', 'Fallback', 'LoadBalance', 'Relay', 'Direct', 'Reject', 'Compatible', 'Pass'].includes(v.type))
    .map(([name, v]) => ({ name, type: v.type }))
  return { groups, nodes }
}

export async function switchNode({ controller, secret, group, node }) {
  await api(controller, `/proxies/${encodeURIComponent(group)}`, {
    method: 'PUT',
    secret,
    body: { name: node },
  })
  return { group, node }
}

/**
 * Pick a different node for a selector group and confirm the egress IP moved.
 * Returns the previous and new egress so the caller can prove the change.
 */
export async function rotateNode({
  controller,
  secret,
  group = 'GLOBAL',
  proxy,
  timeoutMs = 8000,
  prefer = null,
  exclude = [],
  maxAttempts = 3,
}) {
  const { groups } = await listGroups({ controller, secret })
  const target = groups.find((g) => g.name === group) || groups.find((g) => g.name === 'GLOBAL') || groups[0]
  if (!target) throw new Error(`未找到可切换的策略组（请求: ${group}）`)
  const usable = target.nodes.filter((n) => !/DIRECT|REJECT|REJECT-DROP|PASS/i.test(n) && !exclude.includes(n))
  if (!usable.length) throw new Error(`策略组 ${target.name} 没有可切换节点`)
  const before = await currentEgress(proxy, timeoutMs)
  const candidates = prefer
    ? usable.filter((n) => n.toLowerCase().includes(String(prefer).toLowerCase())).concat(usable.filter((n) => !n.toLowerCase().includes(String(prefer).toLowerCase())))
    : usable.slice(usable.indexOf(target.now) + 1).concat(usable.slice(0, Math.max(0, usable.indexOf(target.now) + 1)))
  const tried = []
  for (const node of candidates.slice(0, Math.max(1, maxAttempts))) {
    try {
      await switchNode({ controller, secret, group: target.name, node })
    } catch (e) {
      tried.push({ node, error: String(e?.message || e) })
      continue
    }
    await new Promise((r) => setTimeout(r, 1200))
    const after = await currentEgress(proxy, timeoutMs)
    tried.push({ node, egressIp: after.ip })
    if (after.ip && after.ip !== before.ip) {
      return { group: target.name, node, before: before.ip, after: after.ip, changed: true, tried }
    }
  }
  const after = await currentEgress(proxy, timeoutMs)
  return { group: target.name, node: candidates[0], before: before.ip, after: after.ip, changed: after.ip !== before.ip, tried }
}

async function currentEgress(proxy, timeoutMs) {
  try {
    // Use the multi-source sampler: a single echo service is unreachable from
    // some networks, which would report null and make the whole comparison moot.
    const r = await quickEgress({ proxy, timeoutMs })
    return { ip: r.egressIp, ok: Boolean(r.egressIp), agreement: r.agreement }
  } catch (e) {
    return { ip: null, ok: false, error: String(e?.message || e) }
  }
}

/**
 * One call that answers "what does this machine actually have available":
 * real direct egress, live proxy ports, and controllers.
 */
export async function survey({ proxyPorts = DEFAULT_PROXY_PORTS, controllerPorts = DEFAULT_CONTROLLER_PORTS, timeoutMs = 7000 } = {}) {
  const [proxies, controllers] = await Promise.all([
    scanProxyPorts(proxyPorts, { timeoutMs }),
    scanControllers(controllerPorts),
  ])
  return { proxies, controllers }
}
