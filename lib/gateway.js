/**
 * Local egress gateway.
 *
 * A loopback HTTP proxy that every other tool in the session can point at
 * (`curl --proxy http://127.0.0.1:PORT`), so "hidden egress" is a property of
 * the whole session rather than of one code path. Optionally rotates across a
 * proxy pool on a per-connection basis.
 */
import http from 'node:http'
import net from 'node:net'
import { openTunnel } from './net.js'

function toSocketPair(clientSocket, upstream) {
  clientSocket.on('error', () => { try { upstream.destroy() } catch { /* ignore */ } })
  upstream.on('error', () => { try { clientSocket.destroy() } catch { /* ignore */ } })
  clientSocket.pipe(upstream)
  upstream.pipe(clientSocket)
}

/**
 * @param {object} options
 * @param {number} [options.port] 0 asks the OS for a free port.
 * @param {object|null} [options.proxy] static upstream.
 * @param {object[]} [options.pool] rotating upstreams; takes precedence over `proxy`.
 * @param {number} [options.timeoutMs]
 */
export function createGateway({ port = 0, proxy = null, pool = [], timeoutMs = 15000, onEvent = () => {} } = {}) {
  const upstreams = (pool && pool.length ? pool : proxy ? [proxy] : []).filter(Boolean)
  if (!upstreams.length) throw new Error('网关至少需要一个上游代理')
  let cursor = 0
  const pick = () => {
    if (upstreams.length === 1) return upstreams[0]
    const chosen = upstreams[cursor % upstreams.length]
    cursor += 1
    return chosen
  }

  const server = http.createServer((req, res) => {
    // Plain HTTP through the gateway: absolute-form request target.
    let target
    try {
      target = new URL(req.url)
    } catch {
      res.writeHead(400, { 'content-type': 'text/plain' })
      res.end('egress-gateway: absolute-form URL required')
      return
    }
    const upstream = pick()
    const port = Number(target.port || (target.protocol === 'https:' ? 443 : 80))
    openTunnel({ host: target.hostname, port, proxy: upstream, timeoutMs })
      .then((sock) => {
        const head = `${req.method} ${target.pathname}${target.search} HTTP/1.1\r\n`
        const headers = { ...req.headers, host: target.host, connection: 'close' }
        let raw = head
        for (const [k, v] of Object.entries(headers)) {
          if (v === undefined) continue
          raw += `${k}: ${Array.isArray(v) ? v.join(', ') : v}\r\n`
        }
        raw += '\r\n'
        sock.write(raw)
        if (res.socket) {
          req.pipe(sock)
          sock.pipe(res.socket)
          res.socket.on('error', () => { try { sock.destroy() } catch { /* ignore */ } })
        } else {
          req.pipe(sock)
        }
        sock.on('error', () => { try { res.destroy() } catch { /* ignore */ } })
        onEvent({ type: 'http', host: target.host, upstream: upstream.label })
      })
      .catch((e) => {
        res.writeHead(502, { 'content-type': 'text/plain' })
        res.end(`egress-gateway: upstream failed: ${e.message}`)
        onEvent({ type: 'error', host: target.host, error: String(e.message || e) })
      })
  })

  server.on('connect', (req, clientSocket, head) => {
    const [host, rawPort] = String(req.url).split(':')
    const targetPort = Number(rawPort || 443)
    const upstream = pick()
    openTunnel({ host, port: targetPort, proxy: upstream, timeoutMs })
      .then((sock) => {
        clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
        if (head && head.length) sock.write(head)
        toSocketPair(clientSocket, sock)
        onEvent({ type: 'connect', host, port: targetPort, upstream: upstream.label })
      })
      .catch((e) => {
        try { clientSocket.end(`HTTP/1.1 502 Bad Gateway\r\n\r\n${e.message}`) } catch { /* ignore */ }
        onEvent({ type: 'error', host, error: String(e.message || e) })
      })
  })

  server.on('clientError', (err, socket) => {
    try { socket.destroy() } catch { /* ignore */ }
  })

  return new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, '127.0.0.1', () => {
      const addr = server.address()
      const url = `http://127.0.0.1:${addr.port}`
      resolve({
        url,
        port: addr.port,
        upstreams: upstreams.map((u) => u.label),
        rotate: upstreams.length > 1,
        env: {
          HTTP_PROXY: url,
          HTTPS_PROXY: url,
          ALL_PROXY: url,
          http_proxy: url,
          https_proxy: url,
          all_proxy: url,
        },
        pwshPrefix: `$env:HTTPS_PROXY='${url}'; $env:HTTP_PROXY='${url}'`,
        curlFlag: `--proxy ${url}`,
        close: () => new Promise((done) => {
          let settled = false
          const finish = () => { if (settled) return; settled = true; done() }
          try { server.close(finish) } catch { finish() }
          try { server.closeAllConnections?.() } catch { /* ignore */ }
          setTimeout(finish, 1200)
        }),
      })
    })
  })
}

/** True when something already answers on that loopback port. */
export function portInUse(port) {
  return new Promise((resolve) => {
    const s = net.connect({ host: '127.0.0.1', port })
    const finish = (v) => { try { s.destroy() } catch { /* ignore */ } ; resolve(v) }
    s.setTimeout(800, () => finish(false))
    s.once('connect', () => finish(true))
    s.once('error', () => finish(false))
  })
}
