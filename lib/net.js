/**
 * Raw HTTP/1.1 transport with an optional proxy hop.
 *
 * Deliberately dependency-free: every request is written on a socket we own, so
 * a proxy hop can be a CONNECT tunnel or a SOCKS5 handshake without fighting a
 * global dispatcher / Agent. That is what makes "which route did this request
 * actually leave through" answerable instead of assumed.
 */
import net from 'node:net'
import tls from 'node:tls'
import zlib from 'node:zlib'

export const DEFAULT_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36'

/** Accepts 'tor', 'host:port', 'socks5://u:p@host:port', 'http://host:port'. */
export function parseProxy(spec) {
  if (spec === undefined || spec === null) return null
  let s = String(spec).trim()
  if (!s || s === 'none' || s === 'direct' || s === 'off') return null
  if (s === 'tor' || s === 'torbrowser') s = 'socks5://127.0.0.1:9050'
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = 'http://' + s
  let u
  try {
    u = new URL(s)
  } catch {
    throw new Error(`无法解析代理地址: ${spec}`)
  }
  const proto = u.protocol.replace(':', '').toLowerCase()
  const type = proto === 'socks5h' || proto === 'socks' ? 'socks5'
    : proto === 'socks4' || proto === 'socks4a' ? 'socks4'
      : proto === 'https' ? 'https'
        : proto === 'http' ? 'http'
          : proto
  const port = Number(u.port || (type === 'socks5' || type === 'socks4' ? 1080 : type === 'https' ? 443 : 8080))
  return {
    type,
    host: u.hostname,
    port,
    username: u.username ? decodeURIComponent(u.username) : undefined,
    password: u.password ? decodeURIComponent(u.password) : undefined,
    label: `${type}://${u.hostname}:${port}`,
    raw: s,
  }
}

/** In-order byte reader over a socket, usable for protocol handshakes. */
class ByteReader {
  constructor(socket, timeoutMs = 0) {
    this.socket = socket
    this.buf = Buffer.alloc(0)
    this.pending = null
    this.ended = false
    this.error = null
    this.timer = null
    this._onData = (d) => { this.buf = Buffer.concat([this.buf, d]); this._try() }
    this._onError = (e) => { this.error = e; this._clear(); this._try() }
    this._onClose = () => { this.ended = true; this._clear(); this._try() }
    socket.on('data', this._onData)
    socket.on('error', this._onError)
    socket.on('close', this._onClose)
    // A port can accept TCP and then say nothing forever — that is exactly what
    // DNS/HTTP-only listeners do. Without this deadline the handshake hangs.
    if (timeoutMs > 0) {
      this.timer = setTimeout(() => {
        this.error = new Error('代理握手超时（端口不接受该协议）')
        try { socket.destroy() } catch { /* ignore */ }
        this._try()
      }, timeoutMs)
      this.timer.unref?.()
    }
  }

  _clear() {
    if (this.timer) {
      clearTimeout(this.timer)
      this.timer = null
    }
  }

  _try() {
    const p = this.pending
    if (!p) return
    if (this.buf.length >= p.n) {
      this.pending = null
      p.resolve(this.buf.subarray(0, p.n))
      this.buf = this.buf.subarray(p.n)
    } else if (this.error || this.ended) {
      this.pending = null
      p.reject(this.error || new Error('连接在握手完成前被关闭'))
    }
  }

  read(n) {
    return new Promise((resolve, reject) => {
      if (this.error) return reject(this.error)
      if (this.ended) return reject(new Error('连接在握手完成前被关闭'))
      this.pending = { n, resolve, reject }
      this._try()
    })
  }

  /** Hand the socket back untouched, keeping any not-yet-consumed bytes. */
  detach() {
    this._clear()
    this.socket.removeListener('data', this._onData)
    this.socket.removeListener('error', this._onError)
    this.socket.removeListener('close', this._onClose)
    const rest = this.buf
    this.buf = Buffer.alloc(0)
    // Do not pause: TLSWrap takes over the underlying handle and needs the
    // socket to stay in read-start state, otherwise the handshake never lands.
    if (rest.length) this.socket.unshift(rest)
    return this.socket
  }
}

function connectTcp(host, port, timeoutMs) {
  return new Promise((resolve, reject) => {
    const s = net.connect({ host, port })
    let settled = false
    const fail = (e) => {
      if (settled) return
      settled = true
      s.destroy()
      reject(e)
    }
    s.setTimeout(timeoutMs, () => fail(new Error(`TCP 连接超时 ${host}:${port}`)))
    s.once('connect', () => {
      if (settled) return
      settled = true
      s.setTimeout(0)
      s.removeListener('error', fail)
      resolve(s)
    })
    s.once('error', fail)
  })
}

async function socks5Connect(proxy, host, port, timeoutMs, holder) {
  const s = await connectTcp(proxy.host, proxy.port, timeoutMs)
  if (holder) holder.s = s
  const r = new ByteReader(s, timeoutMs)
  try {
    const auth = Boolean(proxy.username)
    s.write(Buffer.from(auth ? [0x05, 0x02, 0x00, 0x02] : [0x05, 0x01, 0x00]))
    const [ver, method] = await r.read(2)
    if (ver !== 0x05) throw new Error('SOCKS5: 版本号异常')
    if (method === 0x02) {
      const u = Buffer.from(proxy.username || '', 'utf8')
      const p = Buffer.from(proxy.password || '', 'utf8')
      s.write(Buffer.concat([Buffer.from([0x01, u.length]), u, Buffer.from([p.length]), p]))
      const [, status] = await r.read(2)
      if (status !== 0x00) throw new Error('SOCKS5: 用户名/密码认证失败')
    } else if (method !== 0x00) {
      throw new Error('SOCKS5: 代理不接受当前认证方式')
    }
    const name = Buffer.from(host, 'utf8')
    const portBuf = Buffer.alloc(2)
    portBuf.writeUInt16BE(port, 0)
    s.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x03, name.length]), name, portBuf]))
    const head = await r.read(4)
    if (head[1] !== 0x00) throw new Error(`SOCKS5: CONNECT 被拒绝 (code ${head[1]})`)
    if (head[3] === 0x01) await r.read(4)
    else if (head[3] === 0x03) { const l = (await r.read(1))[0]; await r.read(l) }
    else if (head[3] === 0x04) await r.read(16)
    await r.read(2)
    return r.detach()
  } catch (e) {
    s.destroy()
    throw e
  }
}

async function httpConnect(proxy, host, port, timeoutMs, holder) {
  const s = await connectTcp(proxy.host, proxy.port, timeoutMs)
  if (holder) holder.s = s
  const r = new ByteReader(s, timeoutMs)
  try {
    let auth = ''
    if (proxy.username) {
      const token = Buffer.from(`${proxy.username}:${proxy.password || ''}`).toString('base64')
      auth = `Proxy-Authorization: Basic ${token}\r\n`
    }
    s.write(
      `CONNECT ${host}:${port} HTTP/1.1\r\nHost: ${host}:${port}\r\n${auth}` +
      'Proxy-Connection: keep-alive\r\nUser-Agent: ' + DEFAULT_UA + '\r\n\r\n',
    )
    let acc = ''
    while (!acc.endsWith('\r\n\r\n')) {
      acc += (await r.read(1)).toString('latin1')
      if (acc.length > 16384) throw new Error('代理返回的响应头过大')
    }
    const m = /^HTTP\/1\.[01] (\d{3})/.exec(acc)
    if (!m) throw new Error('代理返回了非 HTTP 响应')
    if (m[1] !== '200') throw new Error(`代理 CONNECT 失败: ${acc.split('\r\n')[0]}`)
    return r.detach()
  } catch (e) {
    s.destroy()
    throw e
  }
}

/** Open a TCP socket to host:port, hopping through `proxy` when one is given. */
export async function openTunnel({ host, port, proxy, timeoutMs = 12000 }) {
  const holder = { s: null }
  const task = (async () => {
    if (!proxy) return connectTcp(host, port, timeoutMs)
    if (proxy.type === 'socks5') return socks5Connect(proxy, host, port, timeoutMs, holder)
    if (proxy.type === 'http' || proxy.type === 'https') return httpConnect(proxy, host, port, timeoutMs, holder)
    throw new Error(`不支持的代理类型: ${proxy.type}`)
  })()
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      if (holder.s) { try { holder.s.destroy() } catch { /* ignore */ } }
      reject(new Error(`代理握手整体超时 ${proxy?.label || 'direct'} -> ${host}:${port}`))
    }, timeoutMs + 2000)
    timer.unref?.()
    task.then(
      (s) => { clearTimeout(timer); resolve(s) },
      (e) => { clearTimeout(timer); reject(e) },
    )
  })
}

function dechunk(buf) {
  const out = []
  let i = 0
  while (i < buf.length) {
    const lineEnd = buf.indexOf('\r\n', i)
    if (lineEnd < 0) break
    const size = parseInt(buf.subarray(i, lineEnd).toString('latin1').split(';')[0].trim(), 16)
    if (!Number.isFinite(size) || size < 0) break
    i = lineEnd + 2
    if (size === 0) break
    out.push(buf.subarray(i, i + size))
    i += size + 2
  }
  return Buffer.concat(out)
}

function decodeBody(headers, body, maxOutputLength = 2 * 1024 * 1024) {
  const enc = String(headers['content-encoding'] || '').toLowerCase()
  // Decompression must be bounded by the OUTPUT size: a few hundred compressed
  // bytes can expand into gigabytes, and maxBytes only capped the wire length.
  const opts = { maxOutputLength }
  try {
    if (enc.includes('gzip')) return zlib.gunzipSync(body, opts).toString('utf8')
    if (enc.includes('deflate')) return zlib.inflateSync(body, opts).toString('utf8')
    if (enc.includes('br')) return zlib.brotliDecompressSync(body, opts).toString('utf8')
  } catch {
    /* fall through to raw text */
  }
  return body.toString('utf8')
}

const ALLOWED_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'])
const HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/

/**
 * Reject anything that could break out of the request line or header block.
 * CR/LF in a method, header name or header value is request smuggling; a method
 * that is not a bare token can rewrite the request line itself.
 */
export function assertSafeMethod(method) {
  const m = String(method ?? '').toUpperCase()
  if (!/^[A-Z]+$/.test(m) || !ALLOWED_METHODS.has(m)) {
    throw new Error(`不允许的 HTTP 方法: ${JSON.stringify(method)}`)
  }
  return m
}

export function assertSafeHeader(name, value) {
  if (!HEADER_NAME_RE.test(name)) throw new Error(`非法请求头名: ${JSON.stringify(name)}`)
  const v = String(value ?? '')
  if (/[\r\n]/.test(v)) throw new Error(`请求头 ${name} 含有 CR/LF，拒绝发送`)
  return v
}

function isPrivateHostname(hostname) {
  const h = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '')
  if (h === 'localhost' || h.endsWith('.localhost') || h === '0.0.0.0' || h === '::1' || h === '::') return true
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h)
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])]
    if (a === 10 || a === 127 || a === 0) return true
    if (a === 172 && b >= 16 && b <= 31) return true
    if (a === 192 && b === 168) return true
    if (a === 169 && b === 254) return true // link-local, includes 169.254.169.254
    if (a === 100 && b >= 64 && b <= 127) return true // CGNAT
  }
  if (/^f[cd][0-9a-f]{2}:/.test(h)) return true // ULA
  if (/^fe[89ab][0-9a-f]:/.test(h)) return true // link-local
  return false
}

/**
 * Validate a target before any socket is opened.
 * `allowPrivate: false` is the SSRF guard used by the model-facing tool; the
 * plugin's own probes still need to reach 127.0.0.1 and pass the default.
 */
export function assertSafeUrl(raw, { allowPrivate = true } = {}) {
  let u
  try {
    u = new URL(String(raw))
  } catch {
    throw new Error(`URL 无法解析: ${String(raw).slice(0, 120)}`)
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    throw new Error(`不允许的协议: ${u.protocol}（只接受 http/https）`)
  }
  if (!u.hostname) throw new Error('URL 缺少主机名')
  if (!allowPrivate && isPrivateHostname(u.hostname)) {
    throw new Error(`目标 ${u.hostname} 属于回环/私有/链路本地/元数据地址，已被拒绝`)
  }
  return u
}

function parseHttpResponse(buf) {
  const idx = buf.indexOf('\r\n\r\n')
  if (idx < 0) throw new Error('HTTP 响应不完整')
  const head = buf.subarray(0, idx).toString('latin1')
  const lines = head.split('\r\n')
  const m = /^HTTP\/1\.[01] (\d{3})\s*(.*)$/.exec(lines[0])
  const headers = {}
  for (const line of lines.slice(1)) {
    const i = line.indexOf(':')
    if (i <= 0) continue
    const k = line.slice(0, i).trim().toLowerCase()
    const v = line.slice(i + 1).trim()
    headers[k] = headers[k] ? `${headers[k]}, ${v}` : v
  }
  let body = buf.subarray(idx + 4)
  if (/chunked/i.test(headers['transfer-encoding'] || '')) body = dechunk(body)
  const length = Number(headers['content-length'])
  if (Number.isFinite(length) && length >= 0 && body.length > length) body = body.subarray(0, length)
  return { status: m ? Number(m[1]) : 0, statusText: m ? m[2] : '', headers, body }
}

function readAll(sock, { timeoutMs, maxBytes }) {
  return new Promise((resolve, reject) => {
    let chunks = []
    let total = 0
    let done = false
    const finish = (err, value) => {
      if (done) return
      done = true
      clearTimeout(timer)
      sock.removeListener('data', onData)
      sock.removeListener('end', onEnd)
      sock.removeListener('close', onEnd)
      sock.removeListener('error', onErr)
      if (err) reject(err)
      else resolve(value)
    }
    const onData = (d) => {
      chunks.push(d)
      total += d.length
      if (total > maxBytes) {
        const out = Buffer.concat(chunks).subarray(0, maxBytes)
        sock.destroy()
        finish(null, out)
      }
    }
    const onEnd = () => finish(null, Buffer.concat(chunks))
    const onErr = (e) => finish(e)
    const timer = setTimeout(() => {
      sock.destroy()
      finish(new Error('等待响应超时'))
    }, timeoutMs)
    sock.on('data', onData)
    sock.once('end', onEnd)
    sock.once('close', onEnd)
    sock.once('error', onErr)
  })
}

function tlsWrap(socket, servername, timeoutMs) {
  return new Promise((resolve, reject) => {
    const t = tls.connect({ socket, servername, ALPNProtocols: ['http/1.1'], rejectUnauthorized: true })
    const timer = setTimeout(() => { t.destroy(); reject(new Error(`TLS 握手超时 ${servername}`)) }, timeoutMs)
    t.once('secureConnect', () => { clearTimeout(timer); resolve(t) })
    t.once('error', (e) => { clearTimeout(timer); reject(e) })
  })
}

/**
 * Perform one HTTP(S) request, optionally through a proxy hop.
 * Returns the response plus the route actually used, never an assumption.
 */
export async function exchange({
  url,
  proxy = null,
  method = 'GET',
  headers = {},
  body = null,
  timeoutMs = 12000,
  maxBytes = 512 * 1024,
  userAgent = DEFAULT_UA,
  allowPrivate = true,
} = {}) {
  const started = Date.now()
  // Validate before a socket exists: a bad method rewrites the request line and
  // CR/LF in a header smuggles a second request onto the same connection.
  const safeMethod = assertSafeMethod(method)
  const u = assertSafeUrl(url, { allowPrivate })
  const userHeaders = {}
  for (const [k, v] of Object.entries(headers)) {
    const name = String(k)
    const lower = name.toLowerCase()
    if (lower === 'host' || lower === 'content-length' || lower === 'connection') continue
    userHeaders[name] = assertSafeHeader(name, v)
  }
  const isHttps = u.protocol === 'https:'
  const host = u.hostname
  const port = Number(u.port || (isHttps ? 443 : 80))
  const path = (u.pathname || '/') + (u.search || '')

  let raw = null
  let sock = null
  try {
    raw = await openTunnel({ host, port, proxy, timeoutMs })
    if (isHttps) sock = await tlsWrap(raw, host, timeoutMs)
    else sock = raw
  } catch (e) {
    if (raw) raw.destroy()
    throw e
  }

  try {
    const hdrs = {
      ...userHeaders,
      Host: u.host,
      'User-Agent': userAgent,
      Accept: '*/*',
      'Accept-Language': 'en-US,en;q=0.9',
      'Accept-Encoding': 'identity',
      Connection: 'close',
    }
    const payload = body === null || body === undefined ? null : Buffer.from(String(body), 'utf8')
    if (payload) hdrs['Content-Length'] = String(payload.length)
    let head = `${safeMethod} ${path} HTTP/1.1\r\n`
    for (const [k, v] of Object.entries(hdrs)) {
      if (v === undefined || v === null) continue
      head += `${k}: ${v}\r\n`
    }
    head += '\r\n'
    sock.write(Buffer.from(head, 'latin1'))
    if (payload) sock.write(payload)

    const bytes = await readAll(sock, { timeoutMs, maxBytes })
    const parsed = parseHttpResponse(bytes)
    return {
      ok: parsed.status >= 200 && parsed.status < 400,
      status: parsed.status,
      statusText: parsed.statusText,
      headers: parsed.headers,
      body: decodeBody(parsed.headers, parsed.body, maxBytes),
      route: proxy ? proxy.label : 'direct',
      elapsedMs: Date.now() - started,
    }
  } finally {
    try { sock.destroy() } catch { /* ignore */ }
    if (raw && raw !== sock) { try { raw.destroy() } catch { /* ignore */ } }
  }
}

/** exchange + JSON parse, tolerant of BOM and non-JSON servers. */
export async function getJson(options) {
  const r = await exchange(options)
  let json = null
  try {
    json = JSON.parse(r.body.replace(/^\uFEFF/, ''))
  } catch {
    json = null
  }
  return { ...r, json }
}

/** Best-effort plain TCP probe used to decide whether a proxy endpoint is alive. */
export function tcpProbe(host, port, timeoutMs = 4000) {
  const started = Date.now()
  return new Promise((resolve) => {
    const s = net.connect({ host, port })
    let settled = false
    const finish = (ok, err) => {
      if (settled) return
      settled = true
      s.destroy()
      resolve({ ok, ms: Date.now() - started, error: err ? String(err.message || err) : undefined })
    }
    s.setTimeout(timeoutMs, () => finish(false, new Error('timeout')))
    s.once('connect', () => finish(true))
    s.once('error', (e) => finish(false, e))
  })
}
