/**
 * Egress + exposure probing.
 *
 * Two questions, answered with evidence rather than assumption:
 *   1. Which IP does the outside world currently attribute to this session?
 *   2. Which side channels would still hand out the real one anyway?
 *
 * Judgement rules that matter here:
 *   - v4 and v6 are tallied separately. One service answering over v6 is not
 *     "disagreement", it is a second address family.
 *   - A header echo site's own CDN injects X-Forwarded-For / Via. So the same
 *     site is probed once direct and once tunnelled, and only headers that
 *     appear *because of the tunnel* count as proxy leakage.
 *   - IPv6 bypass is decided by comparing the direct v6 address with the
 *     tunnelled one, not by "did a v6 request succeed".
 */
import { exchange, getJson, parseProxy } from './net.js'

const IPV4_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g
const IPV6_RE = /\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}\b/gi

export function ipsIn(value) {
  if (!value) return []
  return [...(String(value).match(IPV4_RE) || []), ...(String(value).match(IPV6_RE) || [])]
}

/** Independent echo services — disagreement between them is itself a finding. */
export const EGRESS_SOURCES = [
  {
    id: 'cloudflare',
    url: 'https://www.cloudflare.com/cdn-cgi/trace',
    parse: (r) => {
      const t = r.body || ''
      const ip = /(?:^|\n)ip=([^\n]+)/.exec(t)?.[1]?.trim()
      if (!ip) return null
      return {
        ip,
        geo: {
          country: /(?:^|\n)loc=([^\n]+)/.exec(t)?.[1]?.trim(),
          colo: /(?:^|\n)colo=([^\n]+)/.exec(t)?.[1]?.trim(),
        },
      }
    },
  },
  {
    id: 'ipify',
    url: 'https://api.ipify.org?format=json',
    parse: (r) => (r.json?.ip ? { ip: r.json.ip } : null),
  },
  {
    id: 'ipinfo',
    url: 'https://ipinfo.io/json',
    parse: (r) => (r.json?.ip ? {
      ip: r.json.ip,
      geo: {
        country: r.json.country,
        region: r.json.region,
        city: r.json.city,
        org: r.json.org,
        timezone: r.json.timezone,
      },
    } : null),
  },
  {
    id: 'ip-api',
    url: 'http://ip-api.com/json/?fields=status,country,regionName,city,isp,org,as,timezone,query',
    parse: (r) => (r.json?.query ? {
      ip: r.json.query,
      geo: {
        country: r.json.country,
        region: r.json.regionName,
        city: r.json.city,
        org: r.json.org,
        asn: r.json.as,
        timezone: r.json.timezone,
      },
    } : null),
  },
  {
    id: 'ipip',
    url: 'https://myip.ipip.net/json',
    parse: (r) => {
      const ip = r.json?.data?.ip
      if (!ip) return null
      const loc = Array.isArray(r.json?.data?.location) ? r.json.data.location : []
      return { ip, geo: { country: loc[0], region: loc[1], city: loc[2], org: loc[3] } }
    },
  },
  {
    id: 'ipwhois',
    url: 'https://ipwho.is/',
    parse: (r) => (r.json?.ip ? {
      ip: r.json.ip,
      geo: {
        country: r.json.country,
        region: r.json.region,
        city: r.json.city,
        org: r.json.connection?.org || r.json.connection?.isp,
        asn: r.json.connection?.asn ? `AS${r.json.connection.asn}` : undefined,
        timezone: r.json.timezone?.id,
      },
    } : null),
  },
  {
    id: 'ipsb',
    url: 'https://api.ip.sb/geoip',
    parse: (r) => (r.json?.ip ? {
      ip: r.json.ip,
      geo: { country: r.json.country, region: r.json.region, city: r.json.city, org: r.json.organization || r.json.isp },
    } : null),
  },
  {
    id: 'ident',
    url: 'https://ident.me/json',
    parse: (r) => {
      const ip = r.json?.ip || r.json?.address
      return ip ? { ip } : null
    },
  },
]

function classifyIp(ip) {
  if (!ip) return 'unknown'
  if (/^10\.|^192\.168\.|^172\.(1[6-9]|2\d|3[01])\.|^127\.|^169\.254\./.test(ip)) return 'private'
  if (/:/.test(ip)) return 'ipv6'
  return 'ipv4'
}

/**
 * Ask every echo service in parallel. Never throws: a source that fails is data.
 * The reported egress is the v4 majority; v6 answers are reported separately
 * because a dual-stack exit is normal, not a conflict.
 */
export async function probeEgress({ proxy = null, timeoutMs = 9000, sources = EGRESS_SOURCES, concurrency = 8 } = {}) {
  const started = Date.now()
  const results = new Array(sources.length)
  let cursor = 0
  const workers = Array.from({ length: Math.min(concurrency, sources.length) }, async () => {
    while (true) {
      const i = cursor++
      if (i >= sources.length) return
      const src = sources[i]
      try {
        const r = await getJson({ url: src.url, proxy, timeoutMs, maxBytes: 64 * 1024 })
        const picked = src.parse(r)
        results[i] = picked?.ip
          ? { id: src.id, ok: true, status: r.status, ip: picked.ip, geo: picked.geo || {}, elapsedMs: r.elapsedMs }
          : { id: src.id, ok: false, status: r.status, error: '响应中没有可识别的 IP 字段' }
      } catch (e) {
        results[i] = { id: src.id, ok: false, error: String(e?.message || e) }
      }
    }
  })
  await Promise.all(workers)

  const hits = results.filter((r) => r && r.ok)
  const v4 = hits.filter((h) => !h.ip.includes(':'))
  const v6 = hits.filter((h) => h.ip.includes(':'))
  const tally = new Map()
  for (const h of v4) tally.set(h.ip, (tally.get(h.ip) || 0) + 1)
  const ranked = [...tally.entries()].sort((a, b) => b[1] - a[1])
  const primary = ranked[0]?.[0] || v6[0]?.ip || null
  const geo = hits.find((h) => h.ip === primary && Object.keys(h.geo || {}).length)?.geo || {}
  return {
    route: proxy ? proxy.label : 'direct',
    egressIp: primary,
    ipVersion: classifyIp(primary),
    geo,
    agreement: ranked.length <= 1 ? 'consistent' : 'split',
    distinctIps: ranked.map(([ip, n]) => ({ ip, sources: n })),
    ipv6Addresses: [...new Set(v6.map((h) => h.ip))],
    sources: results,
    okSources: hits.length,
    failedSources: results.length - hits.length,
    elapsedMs: Date.now() - started,
  }
}

/** Cheap multi-source sample, used by the watch loop instead of the full sweep. */
export async function quickEgress({ proxy = null, timeoutMs = 7000 } = {}) {
  const picks = EGRESS_SOURCES.filter((s) => ['ipify', 'cloudflare', 'ipsb', 'ip-api', 'ipinfo'].includes(s.id))
  const r = await probeEgress({ proxy, timeoutMs, sources: picks })
  return {
    egressIp: r.egressIp,
    ipVersion: r.ipVersion,
    agreement: r.agreement,
    geo: r.geo,
    distinctIps: r.distinctIps,
    ipv6Addresses: r.ipv6Addresses,
    okSources: r.okSources,
    elapsedMs: r.elapsedMs,
  }
}

const HEADER_ECHO_SITES = [
  { url: 'https://httpbingo.org/headers', pick: (j) => j.headers },
  { url: 'https://httpbin.org/headers', pick: (j) => j.headers },
  { url: 'https://headers.jsontest.com/', pick: (j) => j },
]

/** Header echo: shows what a plain web server observes about this client. */
async function probeObservedHeaders({ proxy, timeoutMs }) {
  for (const site of HEADER_ECHO_SITES) {
    try {
      const r = await getJson({ url: site.url, proxy, timeoutMs, maxBytes: 64 * 1024 })
      if (!r.json) continue
      const h = site.pick(r.json)
      if (!h || typeof h !== 'object') continue
      const lowered = {}
      for (const [k, v] of Object.entries(h)) lowered[k.toLowerCase()] = String(v)
      return { ok: true, source: site.url, headers: lowered }
    } catch {
      /* try the next mirror */
    }
  }
  return { ok: false, error: '所有请求头回显服务均不可达' }
}

async function probeDns({ proxy, timeoutMs }) {
  try {
    const r = await getJson({ url: 'https://edns.ip-api.com/json', proxy, timeoutMs, maxBytes: 32 * 1024 })
    const resolver = r.json?.dns?.ip
    if (!resolver) return { ok: false, error: '回显服务未给出解析器地址' }
    return {
      ok: true,
      resolver,
      resolverGeo: {
        country: r.json.dns.country,
        region: r.json.dns.region,
        city: r.json.dns.city,
      },
    }
  } catch (e) {
    return { ok: false, error: String(e?.message || e) }
  }
}

async function probeIpv6({ proxy, timeoutMs }) {
  for (const url of ['https://v6.ident.me/json', 'https://api6.ipify.org?format=json']) {
    try {
      const r = await getJson({ url, proxy, timeoutMs, maxBytes: 16 * 1024 })
      const ip = r.json?.ip || r.json?.address
      if (ip && String(ip).includes(':')) return { ok: true, address: ip, source: url }
    } catch {
      /* next endpoint */
    }
  }
  return { ok: false }
}

async function probeTor({ proxy, timeoutMs }) {
  try {
    const r = await getJson({ url: 'https://check.torproject.org/api/ip', proxy, timeoutMs, maxBytes: 16 * 1024 })
    if (!r.json) return { ok: false }
    return { ok: true, isTor: Boolean(r.json.IsTor), exitIp: r.json.IP }
  } catch (e) {
    return { ok: false, error: String(e?.message || e) }
  }
}

/**
 * Domestic echo services — exactly the targets mihomo's CN rules send DIRECT.
 * A tunnel that hides you from ipify but not from these is not hiding you.
 */
const DOMESTIC_SOURCES = [
  {
    id: 'ipip',
    url: 'https://myip.ipip.net/json',
    pick: (r) => r.json?.data?.ip || null,
    geo: (r) => (Array.isArray(r.json?.data?.location) ? r.json.data.location.filter(Boolean).join(' ') : null),
  },
  {
    // Plain HTTP on purpose: this host's certificate is expired.
    id: '3322',
    url: 'http://ip.3322.net/',
    pick: (r) => {
      const m = /\b(?:\d{1,3}\.){3}\d{1,3}\b/.exec(r.body || '')
      return m ? m[0] : null
    },
    geo: () => null,
  },
]

export async function probeDomestic({ proxy = null, timeoutMs = 8000 } = {}) {
  const results = await Promise.all(DOMESTIC_SOURCES.map(async (src) => {
    try {
      const r = await getJson({ url: src.url, proxy, timeoutMs, maxBytes: 32 * 1024 })
      const ip = src.pick(r)
      return { id: src.id, ok: Boolean(ip), ip, location: ip ? src.geo(r) : null }
    } catch (e) {
      return { id: src.id, ok: false, error: String(e?.message || e) }
    }
  }))
  const hits = results.filter((r) => r.ok)
  const primary = hits[0] || null
  return {
    ok: Boolean(primary),
    ip: primary?.ip || null,
    location: primary?.location || null,
    consistent: hits.length <= 1 ? true : hits.every((h) => h.ip === primary.ip),
    distinctIps: [...new Set(hits.map((h) => h.ip))],
    sources: results,
  }
}

const LEAK_HEADERS = [
  'x-forwarded-for',
  'x-real-ip',
  'forwarded',
  'via',
  'client-ip',
  'true-client-ip',
  'x-client-ip',
  'x-cluster-client-ip',
  'cf-connecting-ip',
  'x-proxy-id',
  'proxy-connection',
  'x-forwarded-host',
]

function finding(id, severity, title, detail, evidence) {
  return { id, severity, title, detail, evidence }
}

/**
 * Full exposure report.
 * `direct` = this session's real egress; `egress` = the tunnelled egress.
 * Every check is judged against the gap between them.
 */
export async function probeExposure({
  proxy = null,
  direct = null,
  egress = null,
  timeoutMs = 9000,
  includeIpv6 = true,
  includeHeaders = true,
} = {}) {
  const findings = []
  const directIp = direct?.egressIp || null
  const tunnelIp = egress?.egressIp || null

  const [tunnelHeaders, baseHeaders, dns, ipv6Tunnel, ipv6Direct, tor, domestic] = await Promise.all([
    includeHeaders ? probeObservedHeaders({ proxy, timeoutMs }) : Promise.resolve({ ok: false, skipped: true }),
    includeHeaders && proxy ? probeObservedHeaders({ proxy: null, timeoutMs }).catch(() => ({ ok: false })) : Promise.resolve({ ok: false }),
    probeDns({ proxy, timeoutMs }),
    includeIpv6 ? probeIpv6({ proxy, timeoutMs }) : Promise.resolve({ ok: false, skipped: true }),
    includeIpv6 ? probeIpv6({ proxy: null, timeoutMs }).catch(() => ({ ok: false })) : Promise.resolve({ ok: false }),
    probeTor({ proxy, timeoutMs }),
    probeDomestic({ proxy, timeoutMs }),
  ])

  if (proxy && domestic.ok) {
    if (directIp && domestic.ip === directIp) {
      findings.push(finding(
        'domestic-bypass',
        'critical',
        '国内目标仍然看到你的真实 IP',
        `隧道内的国内回显站返回 ${domestic.ip}${domestic.location ? `（${domestic.location}）` : ''}，与直连出口完全相同：代理处于规则分流模式，GEOIP,CN 把国内流量打回了 DIRECT。`,
        domestic,
      ))
    } else {
      findings.push(finding(
        'domestic-tunnelled',
        'info',
        '国内目标也经过隧道',
        `国内回显站看到 ${domestic.ip}${domestic.location ? `（${domestic.location}）` : ''}，与真实出口不同。`,
        domestic,
      ))
    }
  }

  if (tunnelHeaders.ok) {
    const isDirect = !proxy
    const observed = []
    for (const name of LEAK_HEADERS) {
      const value = tunnelHeaders.headers[name]
      if (!value) continue
      const rawIps = ipsIn(value)
      const carriesRealIp = Boolean(directIp && rawIps.includes(directIp))
      // The egress IP appearing in a forwarded header is expected — the far end
      // records its peer. Only *additional* hops are a proxy signature.
      const hopIps = rawIps.filter((ip) => ip !== tunnelIp && ip !== directIp)
      const baseIps = baseHeaders.ok ? ipsIn(baseHeaders.headers[name] || '') : []
      const novelIps = hopIps.filter((ip) => !baseIps.includes(ip))
      // A header the same site returns even on a direct request is its own CDN
      // talking, not our proxy leaking — that is the false positive to kill.
      const presentOnDirect = baseHeaders.ok && Boolean(baseHeaders.headers[name])
      const injectedBySite = isDirect || (presentOnDirect && novelIps.length === 0)
      observed.push({ header: name, value, ips: rawIps, hopIps, novelIps, injectedBySite, carriesRealIp })
    }
    const linkInjected = observed.filter((o) => !o.injectedBySite)
    const realLeak = observed.filter((o) => o.carriesRealIp)

    if (isDirect) {
      // Without a tunnel, seeing your own IP in a header is arithmetic, not a
      // leak. This branch exists to give the tunneled probe a baseline.
      findings.push(finding(
        'direct-baseline',
        'info',
        '直连基线：目标站直接看到你的真实出口 IP',
        observed.length
          ? '未挂隧道时回显头里出现真实 IP 是必然结果，这条只作为对照基线。'
          : '直连时未观察到转发头字段，可作为干净基准。',
        observed.length ? observed : null,
      ))
    } else if (realLeak.length) {
      findings.push(finding(
        'header-real-ip-leak',
        'critical',
        '请求头里出现了真实出口 IP',
        '目标站直接拿到你的真实 IP，隧道在应用层被完全绕过，伪装无效。',
        realLeak,
      ))
    } else if (linkInjected.length) {
      findings.push(finding(
        'header-proxy-signature',
        linkInjected.some((o) => o.novelIps.length) ? 'medium' : 'low',
        '隧道在请求头里留下了可识别签名',
        linkInjected.some((o) => o.novelIps.length)
          ? '出现了直连时看不到的中间 IP，目标站可以数出跳数并识别代理链结构。'
          : '代理没有剥离转发头，属于「匿名但不精英」：目标站能判定你在用代理。',
        linkInjected,
      ))
    } else {
      findings.push(finding(
        'header-clean',
        'info',
        '请求头未泄漏真实 IP',
        observed.length
          ? '出现的转发头里只有出口 IP 本身，其余与直连基线一致，属于链路记录而非代理泄漏。'
          : '未观察到 XFF / Via / Forwarded 等字段。',
        observed.length ? observed : null,
      ))
    }
  }

  if (ipv6Tunnel.ok && ipv6Direct.ok) {
    if (ipv6Tunnel.address === ipv6Direct.address) {
      findings.push(finding(
        'ipv6-bypass',
        'high',
        'IPv6 流量绕过了隧道',
        '隧道内的 IPv6 请求仍然以本机真实 IPv6 地址出去。目标站只要有 AAAA 记录，就会优先走这条旁路。',
        { tunnelAddress: ipv6Tunnel.address, directAddress: ipv6Direct.address },
      ))
    } else {
      findings.push(finding(
        'ipv6-tunnelled',
        'info',
        'IPv6 出口也经过隧道',
        `隧道内 IPv6 出口 ${ipv6Tunnel.address}，与本机 ${ipv6Direct.address} 不同。`,
        { tunnelAddress: ipv6Tunnel.address, directAddress: ipv6Direct.address },
      ))
    }
  } else if (ipv6Tunnel.ok) {
    findings.push(finding(
      'ipv6-tunnelled-only',
      'info',
      '隧道内可用 IPv6',
      `本机直连 IPv6 不可用，隧道提供 ${ipv6Tunnel.address}。`,
      { tunnelAddress: ipv6Tunnel.address },
    ))
  } else if (ipv6Direct.ok) {
    findings.push(finding(
      'ipv6-unforwarded',
      'medium',
      '本机有 IPv6 出口，隧道不转发 IPv6',
      `本机可用 ${ipv6Direct.address}；隧道内 IPv6 测试失败，说明目标站的 AAAA 记录会绕过代理直连。`,
      { directAddress: ipv6Direct.address },
    ))
  } else if (!ipv6Tunnel.skipped && !ipv6Direct.skipped) {
    findings.push(finding('ipv6-none', 'info', '未发现可用 IPv6 出口', '两条路径都只跑 v4，不存在 AAAA 旁路。', null))
  }

  if (dns.ok) {
    const sameAsEgress = directIp && dns.resolver === directIp
    findings.push(finding(
      sameAsEgress ? 'dns-egress-coincidence' : 'dns-separated',
      sameAsEgress ? 'medium' : 'info',
      sameAsEgress ? 'DNS 解析器与真实出口 IP 重合' : 'DNS 解析器可见且与出口分离',
      sameAsEgress
        ? `外部观察到的解析器就是你的出口地址 ${dns.resolver}：DNS 与流量没有分离，隧道断开的瞬间解析请求先暴露。`
        : `外部观察到的解析器：${dns.resolver}。`,
      { resolver: dns.resolver },
    ))
  }

  if (tor.ok) {
    findings.push(finding(
      tor.isTor ? 'tor-exit' : 'tor-no',
      tor.isTor ? 'medium' : 'info',
      tor.isTor ? '当前出口是 Tor 出口节点' : '当前出口不是 Tor 出口节点',
      tor.isTor
        ? '出口已被公开标记为 Tor，目标站可以直接拦截或降权；隐蔽性来自匿名集，不是身份。'
        : '出口不在 Tor 出口列表中。',
      { exitIp: tor.exitIp },
    ))
  }

  const weight = { critical: 100, high: 60, medium: 25, low: 8, info: 0 }
  const riskScore = Math.min(100, findings.reduce((s, f) => s + (weight[f.severity] || 0), 0))
  const level = riskScore >= 90 ? 'critical' : riskScore >= 60 ? 'high' : riskScore >= 25 ? 'medium' : riskScore > 0 ? 'low' : 'clean'
  return {
    route: proxy ? proxy.label : 'direct',
    directIp,
    egressIp: tunnelIp,
    riskScore,
    level,
    findings,
    observedHeaders: tunnelHeaders.ok ? tunnelHeaders.headers : undefined,
    headerBaseline: baseHeaders.ok ? baseHeaders.headers : undefined,
    headerEchoSource: tunnelHeaders.source,
    dns,
    ipv6: { tunnel: ipv6Tunnel, direct: ipv6Direct },
    tor,
    domestic,
  }
}

export { classifyIp, parseProxy }
