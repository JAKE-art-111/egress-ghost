/**
 * Counter-reconnaissance probe site.
 *
 * Stands up a throwaway web server that behaves like a hostile target: it
 * records everything a remote site can observe about the client, and its page
 * runs the same de-anonymisation tricks a real adversary would use. The point is
 * not to prove the tunnel works — it is to find the channels that ignore it.
 *
 * The decisive one is WebRTC: ICE gathers a STUN reflexive candidate over UDP,
 * which no HTTP proxy covers. If that address equals the real egress IP, the
 * "hidden" identity is one page-load away from being linked back.
 */
import http from 'node:http'
import crypto from 'node:crypto'

const PAGE = (token) => `<!doctype html>
<html lang="zh"><head><meta charset="utf-8"><title>probe</title>
<style>body{font:13px/1.5 ui-monospace,Menlo,Consolas,monospace;background:#0b0f14;color:#c9d4e0;padding:24px}
h1{font-size:15px;color:#7ee0c0;font-weight:600}pre{white-space:pre-wrap;word-break:break-all;background:#111820;padding:14px;border-radius:8px}
.ok{color:#7ee0c0}.bad{color:#ff7a7a}</style></head><body>
<h1>counter-recon probe</h1><p>采集本地可被目标站观察到的全部特征…</p><pre id="out">collecting…</pre>
<script>
const T=${JSON.stringify(token)};
(async () => {
  const d = { at: new Date().toISOString() };
  const n = navigator;
  d.ua = n.userAgent;
  d.platform = n.platform;
  d.language = n.language;
  d.languages = n.languages ? Array.from(n.languages) : null;
  d.cores = n.hardwareConcurrency ?? null;
  d.memory = n.deviceMemory ?? null;
  d.touch = 'ontouchstart' in window;
  try { d.timezone = Intl.DateTimeFormat().resolvedOptions().timeZone; } catch (e) { d.timezone = null; }
  d.tzOffset = new Date().getTimezoneOffset();
  d.screen = [screen.width, screen.height, screen.colorDepth, devicePixelRatio];
  try {
    const c = document.createElement('canvas').getContext('webgl');
    const dbg = c && c.getExtension('WEBGL_debug_renderer_info');
    d.webgl = dbg ? [c.getParameter(dbg.UNMASKED_VENDOR_WEBGL), c.getParameter(dbg.UNMASKED_RENDERER_WEBGL)] : null;
  } catch (e) { d.webgl = null; }
  try {
    const cv = document.createElement('canvas'); cv.width = 220; cv.height = 44;
    const x = cv.getContext('2d');
    x.textBaseline = 'top'; x.font = '14px Arial';
    x.fillStyle = '#f60'; x.fillRect(0, 0, 220, 44);
    x.fillStyle = '#069'; x.fillText('egress-ghost-probe', 3, 3);
    d.canvas = cv.toDataURL().slice(-120);
  } catch (e) { d.canvas = null; }
  d.webrtc = [];
  try {
    const pc = new RTCPeerConnection({ iceServers: [
      { urls: 'stun:stun.cloudflare.com:3478' },
      { urls: 'stun:stun.l.google.com:19302' },
    ] });
    pc.createDataChannel('p');
    const seen = new Set();
    pc.onicecandidate = (e) => {
      if (!e.candidate || !e.candidate.candidate) return;
      const p = e.candidate.candidate.split(' ');
      const addr = p[4];
      const ti = p.indexOf('typ');
      const typ = ti >= 0 ? p[ti + 1] : null;
      const key = addr + '|' + typ;
      if (addr && !seen.has(key)) { seen.add(key); d.webrtc.push({ address: addr, type: typ, protocol: p[2] }); }
    };
    await pc.setLocalDescription(await pc.createOffer());
    await new Promise(r => setTimeout(r, 3500));
    pc.close();
  } catch (e) { d.webrtcError = String(e && e.message || e); }
  d.timing = performance.now();
  try {
    await fetch('/collect?t=' + encodeURIComponent(T), {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(d),
    });
  } catch (e) {}
  const pub = d.webrtc.filter(w => w.type === 'srflx').map(w => w.address);
  document.getElementById('out').textContent = JSON.stringify(d, null, 2);
  document.getElementById('out').className = pub.length ? 'bad' : 'ok';
})();
</script></body></html>`

function priv(ip) {
  if (!ip) return false
  if (/^10\.|^127\.|^192\.168\.|^169\.254\.|^::1$|^fe80:/i.test(ip)) return true
  if (/^172\.(1[6-9]|2\d|3[01])\./.test(ip)) return true
  return false
}

/**
 * @param {object} opts
 * @param {number} [opts.port] 0 = OS picks a free port.
 * @param {string} [opts.label] tag stored with every hit.
 */
export function createProbeSite({ port = 0, label = 'default' } = {}) {
  const token = crypto.randomBytes(12).toString('hex')
  const hits = []
  const startedAt = new Date().toISOString()

  const server = http.createServer((req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1')
    const remote = req.socket.remoteAddress
    const remotePort = req.socket.remotePort

    const record = {
      at: new Date().toISOString(),
      label,
      method: req.method,
      path: url.pathname,
      query: Object.fromEntries(url.searchParams),
      remoteAddress: remote,
      remotePort,
      localAddress: req.socket.localAddress,
      headers: req.headers,
      version: req.httpVersion,
    }

    // The token is a capability, not a label: every endpoint requires it, so an
    // unrelated page cannot mint reports or read the probe's page at all.
    if (url.searchParams.get('t') !== token) {
      record.kind = 'rejected'
      record.reason = 'missing-or-wrong-token'
      hits.push(record)
      res.writeHead(403, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' })
      res.end('probe capability token required\n')
      return
    }

    if (url.pathname === '/collect' && req.method === 'POST') {
      // Reject cross-origin simple form posts: only a JSON body can be sent by
      // the same-origin page that already knows the token.
      if (!/^application\/json\b/i.test(String(req.headers['content-type'] || ''))) {
        record.kind = 'rejected'
        record.reason = 'content-type'
        hits.push(record)
        res.writeHead(415, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' })
        res.end('application/json required\n')
        return
      }
      let body = ''
      req.on('data', (c) => { body += c; if (body.length > 128 * 1024) req.destroy() })
      req.on('end', () => {
        let json = null
        try { json = JSON.parse(body) } catch { json = null }
        record.kind = 'browser-report'
        record.client = json
        record.tokenOk = url.searchParams.get('t') === token
        hits.push(record)
        res.writeHead(204, { 'cache-control': 'no-store' })
        res.end()
      })
      return
    }

    if (url.pathname === '/echo') {
      record.kind = 'echo'
      hits.push(record)
      const payload = JSON.stringify({ remoteAddress: remote, remotePort, headers: req.headers }, null, 2)
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' })
      res.end(payload)
      return
    }

    if (url.pathname === '/' || url.pathname === '/index.html') {
      record.kind = 'page'
      hits.push(record)
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' })
      res.end(PAGE(token))
      return
    }

    record.kind = 'other'
    hits.push(record)
    res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' })
    res.end('not found')
  })

  return new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, '127.0.0.1', () => {
      const addr = server.address()
      const origin = `http://127.0.0.1:${addr.port}`
      resolve({
        token,
        port: addr.port,
        url: `${origin}/?t=${token}`,
        origin,
        label,
        startedAt,
        hits,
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

const LEVEL_COLOR = { critical: 100, high: 60, medium: 25, low: 8, info: 0 }

/**
 * Judge what the probe actually captured.
 * @param {{hits: object[]}} site
 * @param {{directIp?: string, egressIp?: string, geo?: object}} ctx
 */
export function analyzeProbe(site, ctx = {}) {
  const { directIp = null, egressIp = null, geo = {} } = ctx
  const findings = []
  const add = (id, severity, title, detail, evidence) =>
    findings.push({ id, severity, title, detail, evidence })

  // Only token-verified reports are trusted: tokenOk is computed per hit and a
  // report that never cleared the capability check must not reach scoring.
  const reports = site.hits.filter((h) => h.kind === 'browser-report' && h.client && h.tokenOk === true)
  const echoes = site.hits.filter((h) => h.kind === 'echo')

  if (!reports.length && !echoes.length) {
    return {
      ok: false,
      reason: '探针还没有收到任何回连：用浏览器打开探针 URL，或让工具经网关访问 /echo。',
      hits: site.hits.length,
      findings: [],
      traceable: null,
      riskScore: 0,
      level: 'unknown',
    }
  }

  for (const rep of reports) {
    const c = rep.client
    const srflx = (c.webrtc || []).filter((w) => w.type === 'srflx').map((w) => w.address)
    const host = (c.webrtc || []).filter((w) => w.type === 'host').map((w) => w.address)

    if (srflx.length) {
      const matchesReal = directIp ? srflx.includes(directIp) : false
      add(
        matchesReal ? 'webrtc-real-ip' : 'webrtc-public',
        matchesReal ? 'critical' : 'high',
        matchesReal ? 'WebRTC 直接泄漏了真实公网 IP' : 'WebRTC 泄漏了公网反射地址',
        matchesReal
          ? `浏览器的 STUN 反射地址正是你的真实出口 ${directIp}。HTTP 代理只代理 TCP，WebRTC 走 UDP 直连，隧道对它完全无效——任何带该脚本的页面都能一发命中。`
          : `STUN 反射地址 ${srflx.join(', ')} 可被目标站获取，用于跨会话关联。`,
        { srflx, directIp, egressIp },
      )
    }
    if (host.length) {
      add('webrtc-local', 'medium', 'WebRTC 暴露了内网地址', `内网候选 ${host.join(', ')} 暴露了本机网段结构。`, { host })
    }
    if (!(c.webrtc || []).length) {
      const mdns = (c.webrtc || []).some((w) => /\.local$/i.test(String(w.address || '')))
      add(
        'webrtc-none',
        'info',
        'WebRTC 没有交回任何可用候选',
        mdns
          ? 'ICE 只给出了 mDNS 混淆名（*.local），没有真实地址——这条路被挡住了。'
          : 'ICE 收集没有产出候选：WebRTC 很可能被浏览器策略禁用。这是好消息，STUN 反射这条去匿名化路径走不通。',
        { webrtc: c.webrtc || [], webrtcError: c.webrtcError || null },
      )
    }

    const tz = c.timezone
    const geoCountry = (geo && geo.country) || null
    if (tz) {
      const cnTz = /^Asia\/(Shanghai|Chongqing|Urumqi|Harbin|Kashgar)$/.test(tz) || tz === 'Asia/Chongqing'
      const exitIsCn = geoCountry === 'CN'
      if (geoCountry && cnTz && !exitIsCn) {
        add(
          'tz-mismatch',
          'high',
          '时区与出口地理位置矛盾',
          `浏览器时区 ${tz}，而出口 IP 归属 ${geoCountry}。目标站把这两个字段一对照，就知道流量来自中国而不是它以为的地区。`,
          { timezone: tz, tzOffset: c.tzOffset, exitCountry: geoCountry, egressIp },
        )
      } else if (geoCountry) {
        add('tz-consistent', 'info', '时区与出口一致', `时区 ${tz}，出口 ${geoCountry}。`, { timezone: tz, exitCountry: geoCountry })
      }
    }

    const lang = c.language || (c.languages && c.languages[0])
    if (lang && geoCountry && geoCountry !== 'CN' && /^zh/i.test(lang)) {
      add(
        'lang-mismatch',
        'medium',
        'Accept-Language / navigator.language 与出口矛盾',
        `浏览器语言 ${lang}，出口归属 ${geoCountry}。语言列表几乎不改，和 IP 一样稳定可关联。`,
        { language: lang, languages: c.languages, exitCountry: geoCountry },
      )
    }

    const fp = {
      ua: c.ua,
      platform: c.platform,
      webgl: c.webgl,
      canvas: c.canvas,
      screen: c.screen,
      cores: c.cores,
      memory: c.memory,
      touch: c.touch,
    }
    const fpFields = Object.entries(fp).filter(([, v]) => v !== null && v !== undefined && v !== '')
    if (fpFields.length >= 4) {
      add(
        'device-fingerprint',
        'medium',
        '设备指纹足够稳定，可跨会话关联',
        `采集到 ${fpFields.length} 个高熵字段（WebGL 渲染器、Canvas 渲染差异、屏幕参数、CPU 核数…）。它们不随代理改变，换 IP 也换不掉这台机器。`,
        fp,
      )
    }

    for (const h of [rep, ...echoes]) {
      const hdr = h.headers || {}
      const xff = hdr['x-forwarded-for'] || hdr['x-real-ip'] || hdr['forwarded']
      if (xff) {
        add('probe-header-leak', 'low', '请求头携带转发链信息', `探针收到 ${xff}`, { header: xff })
      }
      if (directIp && JSON.stringify(hdr).includes(directIp)) {
        add('probe-raw-ip', 'critical', '请求头里出现真实 IP', '探针在请求头中找到了直连出口地址。', { directIp })
      }
    }
  }

  // Several browser reports can accumulate while the probe stays open; the same
  // channel would otherwise be listed once per visit. Keep the most severe
  // instance of each id, and drop "no WebRTC candidates" once a real leak exists.
  const byId = new Map()
  for (const f of findings) {
    const prev = byId.get(f.id)
    if (!prev || (LEVEL_COLOR[f.severity] || 0) > (LEVEL_COLOR[prev.severity] || 0)) byId.set(f.id, f)
  }
  let deduped = [...byId.values()]
  if (deduped.some((f) => f.id === 'webrtc-real-ip' || f.id === 'webrtc-public')) {
    deduped = deduped.filter((f) => f.id !== 'webrtc-none')
  }

  const score = Math.min(100, deduped.reduce((s, f) => s + (LEVEL_COLOR[f.severity] || 0), 0))
  const level = score >= 90 ? 'critical' : score >= 60 ? 'high' : score >= 25 ? 'medium' : score > 0 ? 'low' : 'clean'
  const traceable = deduped.some((f) => f.severity === 'critical' || f.severity === 'high')
  const remediation = []
  if (deduped.some((f) => f.id === 'tz-mismatch')) {
    remediation.push('系统与浏览器时区要跟出口地区一致；给不同身份用隔离的浏览器 profile，不要共用系统时区。')
  }
  if (deduped.some((f) => f.id === 'lang-mismatch')) {
    remediation.push('Accept-Language / navigator.languages 要与出口国家匹配（Chrome 启动参数 --lang，或指纹浏览器里设置）。')
  }
  if (deduped.some((f) => f.id === 'device-fingerprint')) {
    remediation.push('设备指纹跨会话稳定：换 IP 换不掉同一台机器的 WebGL/Canvas/屏幕组合，需要每次用干净 profile。')
  }
  if (deduped.some((f) => f.id.startsWith('webrtc') && f.severity !== 'info')) {
    remediation.push('关闭 WebRTC（edge://flags 或策略 WebRtcLocalIpsAllowedUrls），或让浏览器整体走 TUN。')
  }
  if (deduped.some((f) => f.id === 'probe-header-leak' || f.id === 'probe-raw-ip')) {
    remediation.push('让代理剥离 X-Forwarded-For / Via / Forwarded，不要透传真实链路。')
  }
  return {
    ok: true,
    hits: site.hits.length,
    browserReports: reports.length,
    echoHits: echoes.length,
    directIp,
    egressIp,
    riskScore: score,
    level,
    traceable,
    verdict: traceable
      ? '目标站可以顺着这些通道定位到你的真实身份，当前的代理配置不足以覆盖它们。'
      : '本轮的探针没有找到可用的溯源通道。',
    findings: deduped,
    // Per-client breakdown: "which browser leaked" matters as much as "did it leak".
    reports: reports.map((r) => ({
      at: r.at,
      ua: String(r.client.ua || '').slice(0, 110),
      srflx: (r.client.webrtc || []).filter((w) => w.type === 'srflx').map((w) => w.address),
      host: (r.client.webrtc || []).filter((w) => w.type === 'host').map((w) => w.address),
      timezone: r.client.timezone || null,
      languages: r.client.languages || null,
    })),
    remediation,
  }
}

export { priv }
