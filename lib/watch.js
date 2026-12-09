/**
 * Live egress watcher.
 *
 * The point is drift, not a single reading: anything that changes the exit IP
 * mid-session (node failover, tunnel drop, policy rule, DHCP renew) is an
 * exposure event that links your traffic to two identities at once. Every
 * sample and every transition lands in an append-only JSONL trail.
 */
import fs from 'node:fs'
import path from 'node:path'
import os from 'node:os'
import { quickEgress, probeDomestic } from './probe.js'

export function defaultLogPath() {
  const dir = path.join(os.homedir(), '.opsec-egress')
  try { fs.mkdirSync(dir, { recursive: true }) } catch { /* ignore */ }
  return path.join(dir, 'egress.jsonl')
}

function appendJsonl(file, record) {
  try {
    fs.appendFileSync(file, JSON.stringify(record) + '\n', 'utf8')
  } catch {
    /* a missing trail must not break monitoring */
  }
}

export class EgressWatch {
  constructor({
    proxy = null,
    intervalMs = 20000,
    directIp = null,
    logPath = defaultLogPath(),
    sessionId = null,
    sampleTimeoutMs = 8000,
  } = {}) {
    this.proxy = proxy
    this.intervalMs = Math.max(4000, Number(intervalMs) || 20000)
    this.directIp = directIp
    this.logPath = logPath
    this.sessionId = sessionId
    this.sampleTimeoutMs = sampleTimeoutMs
    this.timer = null
    this.running = false
    this.samples = []
    this.events = []
    this.baselineIp = null
    this.lastIp = null
    this.since = null
    this.sampling = false
    this.maxSamples = 500
    this.domesticState = null
    this.maxEvents = 300
    this.lastError = null
  }

  async sample() {
    if (this.sampling) return null
    this.sampling = true
    const at = new Date().toISOString()
    try {
      const [r, dom] = await Promise.all([
        quickEgress({ proxy: this.proxy, timeoutMs: this.sampleTimeoutMs }),
        probeDomestic({ proxy: this.proxy, timeoutMs: this.sampleTimeoutMs }).catch(() => null),
      ])
      const domesticIp = dom?.ok ? dom.ip : null
      const record = {
        at,
        route: this.proxy?.label || 'direct',
        ip: r.egressIp,
        ipVersion: r.ipVersion,
        agreement: r.agreement,
        geo: r.geo,
        domesticIp,
        domesticLeak: Boolean(domesticIp && this.directIp && domesticIp === this.directIp),
        elapsedMs: r.elapsedMs,
      }
      this.lastError = null
      this.samples.push(record)
      if (this.samples.length > this.maxSamples) this.samples.shift()
      this._evaluate(record)
      this.lastIp = record.ip
      appendJsonl(this.logPath, { kind: 'sample', sessionId: this.sessionId, ...record })
      return record
    } catch (e) {
      const record = { at, route: this.proxy?.label || 'direct', ip: null, error: String(e?.message || e) }
      this.lastError = record.error
      this.samples.push(record)
      if (this.samples.length > this.maxSamples) this.samples.shift()
      this._pushEvent({
        at,
        type: 'blackout',
        severity: 'high',
        message: `出口采样失败：${record.error}。隧道中断期间，系统可能已回落直连。`,
        ip: null,
      })
      appendJsonl(this.logPath, { kind: 'blackout', sessionId: this.sessionId, ...record })
      return record
    } finally {
      this.sampling = false
    }
  }

  _pushEvent(ev) {
    this.events.push(ev)
    if (this.events.length > this.maxEvents) this.events.shift()
    appendJsonl(this.logPath, { kind: 'event', sessionId: this.sessionId, ...ev })
  }

  _evaluate(record) {
    if (!record.ip) return
    // Domestic exposure is judged before anything else: a tunnel that covers
    // overseas targets while GEOIP,CN sends Chinese traffic to DIRECT has not
    // hidden anyone, and this can flip back at any Verge config reload.
    if (this.directIp) {
      const leaking = record.domesticLeak === true
      if (leaking && this.domesticState !== true) {
        this.domesticState = true
        this._pushEvent({
          at: record.at,
          type: 'domestic-bypass',
          severity: 'critical',
          message: `国内目标仍看到真实 IP ${record.domesticIp}：分流模式被重置为 rule 了。`,
          ip: record.domesticIp,
        })
      } else if (!leaking && record.domesticIp && this.domesticState !== false) {
        this.domesticState = false
        this._pushEvent({
          at: record.at,
          type: 'domestic-covered',
          severity: 'info',
          message: `国内出口 ${record.domesticIp}，已与真实 IP 分离。`,
          ip: record.domesticIp,
        })
      }
    }
    if (this.baselineIp === null) {
      this.baselineIp = record.ip
      this.since = record.at
      this._pushEvent({
        at: record.at,
        type: 'baseline',
        severity: 'info',
        message: `基线出口已锁定：${record.ip}`,
        ip: record.ip,
      })
      return
    }
    if (this.directIp && record.ip === this.directIp) {
      this._pushEvent({
        at: record.at,
        type: 'exposed',
        severity: 'critical',
        message: `出口回落到真实 IP ${record.ip} —— 伪装已经失效，此后所有流量都能直接归属到你。`,
        ip: record.ip,
      })
      return
    }
    if (record.ip !== this.lastIp) {
      this._pushEvent({
        at: record.at,
        type: 'drift',
        severity: 'medium',
        message: `出口 IP 发生变化：${this.lastIp} → ${record.ip}。两个 IP 出现在同一会话里，可被关联。`,
        from: this.lastIp,
        ip: record.ip,
      })
    } else if (record.agreement === 'split') {
      this._pushEvent({
        at: record.at,
        type: 'split',
        severity: 'high',
        message: '不同回显源给出了不同的出口 IP —— 存在分流或部分直连。',
        ip: record.ip,
      })
    }
  }

  start() {
    if (this.running) return this.status()
    this.running = true
    this.since = new Date().toISOString()
    this.sample().catch(() => {})
    this.timer = setInterval(() => { this.sample().catch(() => {}) }, this.intervalMs)
    this.timer.unref?.()
    return this.status()
  }

  stop() {
    if (this.timer) clearInterval(this.timer)
    this.timer = null
    this.running = false
    return this.status()
  }

  status() {
    const last = this.samples[this.samples.length - 1] || null
    return {
      running: this.running,
      intervalMs: this.intervalMs,
      route: this.proxy?.label || 'direct',
      directIp: this.directIp,
      baselineIp: this.baselineIp,
      currentIp: this.lastIp,
      since: this.since,
      samples: this.samples.length,
      eventCount: this.events.length,
      lastSample: last,
      lastError: this.lastError,
      logPath: this.logPath,
      recentEvents: this.events.slice(-12),
    }
  }

  /** Read back the persisted trail (survives a Harness restart). */
  tail(limit = 40) {
    try {
      const lines = fs.readFileSync(this.logPath, 'utf8').trim().split('\n').filter(Boolean)
      return lines.slice(-Math.max(1, limit)).map((l) => {
        try { return JSON.parse(l) } catch { return { raw: l } }
      })
    } catch {
      return []
    }
  }
}
