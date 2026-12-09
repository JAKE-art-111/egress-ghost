/**
 * mihomo (Clash Meta) runtime control.
 *
 * A proxy port decides nothing by itself: in `rule` mode mihomo sends
 * `GEOIP,CN` and a pile of Chinese domain suffixes to DIRECT, so a domestic
 * target still sees the real address no matter which port you hand it to.
 * Forcing everything through the tunnel therefore means flipping the runtime
 * mode, and that requires the controller.
 *
 * Clash Verge exposes the controller over a Windows named pipe instead of TCP
 * (`external-controller` ends up empty), so the pipe is the only working door
 * on this machine. Also: `PATCH /configs` works, `PUT /configs` answers 204 and
 * changes nothing — verified against v1.19.33.
 */
import fs from 'node:fs'
import net from 'node:net'

const PIPE_DIR = '\\\\.\\pipe\\'
const PIPE_PATTERN = /^(verge-mihomo|clash|mihomo|clash-verge)/i
const TCP_CANDIDATES = [9090, 9091, 9097, 6170, 9283, 19097, 9099]

/** Named pipes that look like a Clash-family controller. */
export function listMihomoPipes() {
  try {
    return fs.readdirSync(PIPE_DIR).filter((n) => PIPE_PATTERN.test(n))
  } catch {
    return []
  }
}

/** One HTTP request over a Windows named pipe, read to EOF. */
function pipeRequest(pipeName, { method = 'GET', path = '/configs', body = null, timeoutMs = 6000 } = {}) {
  return new Promise((resolve, reject) => {
    let settled = false
    let socket
    const finish = (err, value) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      try { socket?.destroy() } catch { /* ignore */ }
      if (err) reject(err)
      else resolve(value)
    }
    const timer = setTimeout(() => finish(new Error('mihomo 管道请求超时')), timeoutMs)
    try {
      socket = net.connect(pipeName)
    } catch (e) {
      finish(e)
      return
    }
    // Bytes, never a decoded string: proxy payloads carry UTF-8 node names and
    // decoding early corrupts them once chunk framing is stripped.
    const chunks = []
    socket.once('error', (e) => finish(e))
    socket.once('connect', () => {
      const payload = body === null ? '' : JSON.stringify(body)
      let head = `${method} ${path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nConnection: close\r\n`
      if (payload) {
        head += `Content-Type: application/json\r\nContent-Length: ${Buffer.byteLength(payload)}\r\n`
      }
      socket.write(head + '\r\n' + payload)
    })
    socket.on('data', (d) => chunks.push(d))
    const complete = () => {
      const raw = Buffer.concat(chunks)
      const idx = raw.indexOf('\r\n\r\n')
      if (idx < 0) return finish(new Error('mihomo 管道响应不完整'))
      const head = raw.subarray(0, idx).toString('latin1')
      let payload = raw.subarray(idx + 4)
      if (/transfer-encoding:\s*chunked/i.test(head)) payload = dechunk(payload)
      const text = payload.toString('utf8')
      const status = Number((/^HTTP\/1\.[01] (\d{3})/.exec(head) || [])[1] || 0)
      let json = null
      try { json = text ? JSON.parse(text) : null } catch { json = null }
      finish(null, { status, json, text })
    }
    socket.once('end', complete)
    socket.once('close', () => { if (!settled) complete() })
  })
}

function dechunk(buf) {
  const out = []
  let i = 0
  while (i < buf.length) {
    const lineEnd = buf.indexOf('\r\n', i)
    if (lineEnd < 0) break
    const size = parseInt(buf.subarray(i, lineEnd).toString('latin1').split(';')[0].trim(), 16)
    if (!Number.isFinite(size) || size <= 0) break
    i = lineEnd + 2
    out.push(buf.subarray(i, i + size))
    i += size + 2
  }
  return Buffer.concat(out)
}

async function tcpRequest(base, { method = 'GET', path = '/configs', body = null, timeoutMs = 6000, secret } = {}) {
  const headers = { accept: 'application/json' }
  if (secret) headers.authorization = `Bearer ${secret}`
  if (body !== null) headers['content-type'] = 'application/json'
  const res = await fetch(`${base}${path}`, {
    method,
    headers,
    body: body === null ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(timeoutMs),
  })
  const text = await res.text()
  let json = null
  try { json = text ? JSON.parse(text) : null } catch { json = null }
  return { status: res.status, json, text }
}

/**
 * Find a live controller and read its runtime mode.
 * Returns undefined when nothing answers — the caller must then say so instead
 * of pretending the tunnel covers domestic traffic.
 */
export async function discoverMihomo({ secret, timeoutMs = 2500 } = {}) {
  for (const name of listMihomoPipes()) {
    const address = `${PIPE_DIR}${name}`
    try {
      const v = await pipeRequest(address, { path: '/version', timeoutMs })
      if (v.status !== 200 || !v.json) continue
      const cfg = await pipeRequest(address, { path: '/configs', timeoutMs }).catch(() => null)
      return {
        kind: 'pipe',
        address,
        label: name,
        version: v.json.version || null,
        meta: Boolean(v.json.meta),
        mode: cfg?.json?.mode || null,
        mixedPort: cfg?.json?.['mixed-port'] ?? null,
        socksPort: cfg?.json?.['socks-port'] ?? null,
        tunEnabled: Boolean(cfg?.json?.tun?.enable),
      }
    } catch {
      /* next candidate */
    }
  }
  for (const port of TCP_CANDIDATES) {
    const base = `http://127.0.0.1:${port}`
    try {
      const v = await tcpRequest(base, { path: '/version', timeoutMs, secret })
      if (v.status !== 200 || !v.json) continue
      const cfg = await tcpRequest(base, { path: '/configs', timeoutMs, secret }).catch(() => null)
      return {
        kind: 'tcp',
        address: base,
        label: `tcp:${port}`,
        version: v.json.version || null,
        meta: Boolean(v.json.meta),
        mode: cfg?.json?.mode || null,
        mixedPort: cfg?.json?.['mixed-port'] ?? null,
        socksPort: cfg?.json?.['socks-port'] ?? null,
        tunEnabled: Boolean(cfg?.json?.tun?.enable),
      }
    } catch {
      /* next candidate */
    }
  }
  return undefined
}

async function call(api, method, path, body, timeoutMs = 6000) {
  if (api.kind === 'pipe') {
    return pipeRequest(api.address, { method, path, body, timeoutMs })
  }
  return tcpRequest(api.address, { method, path, body, timeoutMs })
}

export async function readMode(api) {
  const r = await call(api, 'GET', '/configs')
  return r.status === 200 ? r.json?.mode ?? null : null
}

/** Full runtime config (tun block, ports, mode). */
export async function readRuntime(api) {
  const r = await call(api, 'GET', '/configs')
  if (r.status !== 200 || !r.json) throw new Error(`读取运行配置失败: HTTP ${r.status}`)
  return r.json
}

/** Merge a partial runtime config. mihomo honours PATCH; PUT is a no-op. */
export async function patchRuntime(api, body) {
  const r = await call(api, 'PATCH', '/configs', body)
  if (r.status !== 200 && r.status !== 204) {
    throw new Error(`mihomo 拒绝配置更新: HTTP ${r.status} ${String(r.text || '').slice(0, 120)}`)
  }
  return r.status
}

/** Full proxy/groups snapshot. The pipe answers this one chunked and large. */
export async function proxySnapshot(api) {
  const r = await call(api, 'GET', '/proxies', undefined, 20000)
  if (r.status !== 200 || !r.json) throw new Error(`读取代理组失败: HTTP ${r.status}`)
  return r.json.proxies || {}
}

/**
 * Switch the runtime mode. `PATCH` is the only verb mihomo honours here.
 * @returns the mode read back afterwards, which is the actual proof.
 */
export async function setMode(api, mode) {
  const wanted = String(mode).toLowerCase()
  if (!['rule', 'global', 'direct'].includes(wanted)) throw new Error(`不支持的 mihomo 模式: ${mode}`)
  const patch = await call(api, 'PATCH', '/configs', { mode: wanted })
  if (patch.status !== 200 && patch.status !== 204) {
    throw new Error(`mihomo 拒绝切换模式: HTTP ${patch.status} ${String(patch.text || '').slice(0, 120)}`)
  }
  await new Promise((r) => setTimeout(r, 400))
  const actual = await readMode(api)
  return { requested: wanted, actual, applied: actual === wanted }
}

/** Select a proxy node inside a group (selector only). */
export async function selectNode(api, group, node) {
  const enc = encodeURIComponent(group)
  const r = await call(api, 'PUT', `/proxies/${enc}`, { name: node })
  return { status: r.status, ok: r.status === 204 || r.status === 200 }
}

export async function listGroups(api) {
  const r = await call(api, 'GET', '/proxies')
  if (r.status !== 200 || !r.json) throw new Error(`读取代理组失败: HTTP ${r.status}`)
  const proxies = r.json.proxies || {}
  const groups = []
  for (const [name, v] of Object.entries(proxies)) {
    if (!['Selector', 'URLTest', 'Fallback', 'LoadBalance', 'Relay'].includes(v.type)) continue
    groups.push({ name, type: v.type, now: v.now, nodes: v.all || [] })
  }
  return groups
}
