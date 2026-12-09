/**
 * Egress Ghost — panel UI.
 *
 * Lives in the sidebar rail beside the plugin market and renders its page in the
 * central column, keyed by the same id. All data comes from the Host route
 * `/api/opsec-egress/*`, so the page never duplicates probing logic: it shows
 * what the Host measured and asks the Host to act.
 */
window.__ModuleLoader__.load({
  id: 'dsh-egress-ghost',
  factory(require) {
    const React = require('react')
    const h = React.createElement
    const API = '/api/opsec-egress'

    const TEXT = {
      zh: {
        title: '出口伪装',
        subtitle: '实时出口身份与暴露面监控',
        refresh: '刷新',
        hide: '一键隐藏',
        rehide: '重新隐藏',
        scan: '全量体检',
        rotate: '换出口 IP',
        watchOn: '开启监控',
        watchOff: '停止监控',
        trueEgress: '真实直连出口',
        currentEgress: '当前出口',
        gateway: '本地网关',
        monitor: '出口监控',
        exposure: '暴露面',
        noData: '读取中…',
        unreachable: 'Host 接口不可达',
        clean: '已伪装',
        dirty: '裸奔中',
        partial: '已伪装 · 有暴露',
        noGateway: '尚未建立',
        samples: '采样',
        events: '事件',
        running: '运行中',
        stopped: '已停止',
        findings: '检测项',
        timeline: '出口事件时间线',
        noEvents: '还没有事件。开始监控后会记录漂移与回落。',
        usage: '把这个网关给任何工具使用',
        copy: '复制',
        copied: '已复制',
        busy: '执行中…',
        result: '最近一次结果',
        notHiddenHint: '当前流量未经隧道，目标站看到的就是你的真实地址。',
        noExposure: '尚未体检',
        logPath: '事件日志',
        tunnelMode: '隧道模式',
        forceGlobal: '强制全局',
        restoreRule: '恢复分流',
        unhide: '解除伪装',
        counterrecon: '反侦察',
        report: '出报告',
        probeHits: '回连',
        probeHint: '用浏览器打开这个地址，它会模拟恶意目标采集并回连。',
        guard: '封 STUN',
        unguard: '解封 STUN',
        tunOn: 'TUN 开',
        tunOff: 'TUN 关',
        stunGuard: 'STUN 防护',
        tunCard: 'TUN 路由',
        guarded: '已拦截',
        unguarded: '未拦截',
        tunRouted: '已接管',
        tunNotRouted: '未接管',
        modeRule: '国内直连',
        modeGlobal: '全流量走隧道',
      },
      en: {
        title: 'Egress Ghost',
        subtitle: 'Live egress identity and exposure monitoring',
        refresh: 'Refresh',
        hide: 'Hide now',
        rehide: 'Re-hide',
        scan: 'Full scan',
        rotate: 'Rotate exit',
        watchOn: 'Start watch',
        watchOff: 'Stop watch',
        trueEgress: 'Real direct egress',
        currentEgress: 'Current egress',
        gateway: 'Local gateway',
        monitor: 'Egress watch',
        exposure: 'Exposure',
        noData: 'Loading…',
        unreachable: 'Host route unreachable',
        clean: 'Masked',
        dirty: 'Exposed',
        partial: 'Masked · exposures',
        noGateway: 'not built',
        samples: 'samples',
        events: 'events',
        running: 'running',
        stopped: 'stopped',
        findings: 'Findings',
        timeline: 'Egress event timeline',
        noEvents: 'No events yet. Drift and fallback are recorded once watch runs.',
        usage: 'Point any tool at this gateway',
        copy: 'Copy',
        copied: 'Copied',
        busy: 'Working…',
        result: 'Last result',
        notHiddenHint: 'Traffic is not tunnelled — targets see your real address.',
        noExposure: 'not scanned yet',
        logPath: 'Event log',
        tunnelMode: 'Tunnel mode',
        forceGlobal: 'Force global',
        restoreRule: 'Restore rules',
        unhide: 'Unmask',
        counterrecon: 'Counter-recon',
        report: 'Report',
        probeHits: 'hits',
        probeHint: 'Open this in a browser: it plays a hostile target and reports back.',
        guard: 'Block STUN',
        unguard: 'Allow STUN',
        tunOn: 'TUN on',
        tunOff: 'TUN off',
        stunGuard: 'STUN guard',
        tunCard: 'TUN route',
        guarded: 'blocked',
        unguarded: 'open',
        tunRouted: 'routed',
        tunNotRouted: 'not routed',
        modeRule: 'CN goes direct',
        modeGlobal: 'everything tunnelled',
      },
    }
    const lang = typeof navigator !== 'undefined' && /^zh/i.test(navigator.language || '') ? 'zh' : 'en'
    const T = TEXT[lang]

    const SEVERITY_COLOR = {
      critical: 'var(--dsw-alias-state-error-primary)',
      high: 'var(--dsw-alias-state-error-primary)',
      medium: 'var(--dsw-alias-state-warn-primary)',
      low: 'var(--dsw-alias-label-secondary)',
      info: 'var(--dsw-alias-label-tertiary)',
    }
    const LEVEL_COLOR = {
      clean: 'var(--dsw-alias-state-success-primary)',
      low: 'var(--dsw-alias-state-success-primary)',
      medium: 'var(--dsw-alias-state-warn-primary)',
      high: 'var(--dsw-alias-state-error-primary)',
      critical: 'var(--dsw-alias-state-error-primary)',
    }

    function Styles() {
      return h('style', null, `
.eg-root { height: 100%; overflow: auto; background: var(--dsw-alias-bg-base); color: var(--dsw-alias-label-primary); }
.eg-inner { max-width: 1000px; margin: 0 auto; padding: 26px 30px 56px; }
.eg-head { display: flex; align-items: center; gap: 14px; margin-bottom: 22px; }
.eg-mark { color: var(--dsw-alias-brand-primary); display: flex; }
.eg-titles { display: flex; flex-direction: column; gap: 3px; min-width: 0; }
.eg-title { font-size: 20px; font-weight: 650; letter-spacing: .2px; }
.eg-sub { font-size: 12.5px; color: var(--dsw-alias-label-secondary); }
.eg-head-right { margin-left: auto; display: flex; align-items: center; gap: 8px; }
.eg-badge { display: inline-flex; align-items: center; gap: 6px; padding: 5px 11px; border-radius: 999px; font-size: 12px; font-weight: 600; border: 1px solid var(--dsw-alias-border-l1); }
.eg-dot { width: 7px; height: 7px; border-radius: 50%; }
.eg-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; margin-bottom: 14px; }
.eg-card { background: var(--dsw-alias-bg-layer-1); border: 1px solid var(--dsw-alias-border-l1); border-radius: 12px; padding: 13px 15px; min-width: 0; }
.eg-card-lg { background: var(--dsw-alias-bg-layer-1); border: 1px solid var(--dsw-alias-border-l1); border-radius: 12px; padding: 16px 18px; margin-bottom: 14px; }
.eg-label { font-size: 11.5px; text-transform: uppercase; letter-spacing: .7px; color: var(--dsw-alias-label-tertiary); margin-bottom: 7px; }
.eg-value { font-size: 17px; font-weight: 620; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; word-break: break-all; line-height: 1.25; }
.eg-value-sm { font-size: 13.5px; font-weight: 560; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; word-break: break-all; }
.eg-meta { font-size: 11.5px; color: var(--dsw-alias-label-secondary); margin-top: 5px; }
.eg-actions { display: flex; flex-wrap: wrap; gap: 9px; margin: 4px 0 18px; }
.eg-btn { appearance: none; cursor: pointer; border-radius: 9px; padding: 8px 15px; font-size: 13px; font-weight: 570; font-family: inherit; border: 1px solid var(--dsw-alias-border-l2); background: var(--dsw-alias-bg-layer-2); color: var(--dsw-alias-label-primary); transition: filter .12s ease, opacity .12s ease; }
.eg-btn:hover:not(:disabled) { filter: brightness(1.07); }
.eg-btn:disabled { opacity: .5; cursor: default; }
.eg-btn-primary { background: var(--dsw-alias-brand-primary); border-color: transparent; color: #fff; }
.eg-btn-quiet { background: transparent; }
.eg-btn-danger { background: transparent; border-color: var(--dsw-alias-state-error-primary); color: var(--dsw-alias-state-error-primary); }
.eg-row { display: flex; align-items: flex-start; gap: 10px; padding: 9px 0; border-top: 1px solid var(--dsw-alias-border-l1); }
.eg-row:first-child { border-top: none; }
.eg-sev { flex: none; font-size: 10.5px; font-weight: 700; letter-spacing: .5px; text-transform: uppercase; padding: 3px 7px; border-radius: 6px; border: 1px solid currentColor; }
.eg-row-body { min-width: 0; }
.eg-row-title { font-size: 13px; font-weight: 560; }
.eg-row-detail { font-size: 12px; color: var(--dsw-alias-label-secondary); margin-top: 3px; line-height: 1.5; }
.eg-time { font-size: 11px; color: var(--dsw-alias-label-tertiary); font-variant-numeric: tabular-nums; flex: none; }
.eg-code { display: flex; align-items: center; gap: 10px; background: var(--dsw-alias-bg-base); border: 1px solid var(--dsw-alias-border-l1); border-radius: 8px; padding: 9px 12px; margin-top: 9px; }
.eg-code-text { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; color: var(--dsw-alias-label-secondary); overflow-x: auto; white-space: nowrap; flex: 1; }
.eg-note { font-size: 12px; line-height: 1.55; color: var(--dsw-alias-label-secondary); }
.eg-warn { border: 1px solid var(--dsw-alias-state-warn-primary); border-radius: 10px; padding: 10px 13px; margin-bottom: 14px; font-size: 12.5px; color: var(--dsw-alias-label-primary); background: color-mix(in srgb, var(--dsw-alias-state-warn-primary) 9%, transparent); }
.eg-err { border: 1px solid var(--dsw-alias-state-error-primary); border-radius: 10px; padding: 10px 13px; margin-bottom: 14px; font-size: 12.5px; color: var(--dsw-alias-label-primary); background: color-mix(in srgb, var(--dsw-alias-state-error-primary) 9%, transparent); }
.eg-ring { display: flex; align-items: center; gap: 18px; }
.eg-sec-title { font-size: 13px; font-weight: 620; margin-bottom: 10px; display: flex; align-items: center; gap: 8px; }
.eg-count { font-size: 11px; color: var(--dsw-alias-label-tertiary); font-weight: 500; }
.eg-empty { font-size: 12.5px; color: var(--dsw-alias-label-tertiary); padding: 6px 0; }
`)
    }

    const mark = (size, active) => h('svg', {
      width: size, height: size, viewBox: '0 0 64 64', 'aria-hidden': true,
      style: { display: 'block', opacity: active ? 1 : 0.82 },
    },
    h('path', {
      d: 'M32 4 55 12v20c0 12.8-8.6 22.6-23 28C17.6 54.6 9 44.8 9 32V12L32 4Z',
      fill: 'currentColor', opacity: 0.16,
    }),
    h('path', {
      d: 'M32 4 55 12v20c0 12.8-8.6 22.6-23 28C17.6 54.6 9 44.8 9 32V12L32 4Z',
      fill: 'none', stroke: 'currentColor', strokeWidth: 3.2, strokeLinejoin: 'round',
    }),
    h('circle', { cx: 24, cy: 30, r: 3.1, fill: 'currentColor' }),
    h('circle', { cx: 40, cy: 30, r: 3.1, fill: 'currentColor' }),
    h('path', { d: 'M25 41h14', stroke: 'currentColor', strokeWidth: 3.1, strokeLinecap: 'round' }))

    function SidebarIcon(props) {
      return mark(props && props.size ? props.size : 20, props && props.active)
    }

    function Ring({ score, level }) {
      const r = 26
      const c = 2 * Math.PI * r
      const pct = Math.max(0, Math.min(100, Number(score) || 0))
      const color = LEVEL_COLOR[level] || 'var(--dsw-alias-label-tertiary)'
      return h('svg', { width: 68, height: 68, viewBox: '0 0 68 68', 'aria-hidden': true },
        h('circle', { cx: 34, cy: 34, r, fill: 'none', stroke: 'var(--dsw-alias-border-l1)', strokeWidth: 6 }),
        h('circle', {
          cx: 34, cy: 34, r, fill: 'none', stroke: color, strokeWidth: 6,
          strokeLinecap: 'round', strokeDasharray: c,
          strokeDashoffset: c * (1 - pct / 100),
          transform: 'rotate(-90 34 34)',
        }),
        h('text', {
          x: 34, y: 39, textAnchor: 'middle',
          fontSize: 17, fontWeight: 650, fill: 'var(--dsw-alias-label-primary)',
        }, String(pct)))
    }

    function Card({ label, children, meta, mono }) {
      return h('div', { className: 'eg-card' },
        h('div', { className: 'eg-label' }, label),
        h('div', { className: mono === false ? 'eg-value-sm' : 'eg-value' }, children),
        meta ? h('div', { className: 'eg-meta' }, meta) : null)
    }

    function useEgress() {
      const [data, setData] = React.useState(null)
      const [error, setError] = React.useState(null)
      const refresh = React.useCallback(async () => {
        try {
          const res = await fetch(`${API}/state`, {
            credentials: 'same-origin',
            headers: { accept: 'application/json', 'x-requested-with': 'dsh-egress-ghost' },
          })
          if (!res.ok) throw new Error(`HTTP ${res.status}`)
          setData(await res.json())
          setError(null)
        } catch (e) {
          setError(String((e && e.message) || e))
        }
      }, [])
      React.useEffect(() => {
        let alive = true
        refresh()
        const id = setInterval(() => { if (alive) refresh() }, 3000)
        return () => { alive = false; clearInterval(id) }
      }, [refresh])
      return { data, error, refresh }
    }

    function Panel() {
      const { data, error, refresh } = useEgress()
      const [busy, setBusy] = React.useState(null)
      const [last, setLast] = React.useState(null)
      const [copied, setCopied] = React.useState(false)

      const act = React.useCallback(async (path, body) => {
        setBusy(path)
        setLast(null)
        try {
          const res = await fetch(`${API}${path}`, {
            method: 'POST',
            credentials: 'same-origin',
            headers: {
              'content-type': 'application/json',
              accept: 'application/json',
              'x-requested-with': 'dsh-egress-ghost',
            },
            body: JSON.stringify(body || {}),
          })
          const json = await res.json()
          setLast({ path, json })
          await refresh()
        } catch (e) {
          setLast({ path, json: { ok: false, error: String((e && e.message) || e) } })
        } finally {
          setBusy(null)
        }
      }, [refresh])

      const copy = async (text) => {
        try {
          await navigator.clipboard.writeText(text)
          setCopied(true)
          setTimeout(() => setCopied(false), 1400)
        } catch { /* clipboard unavailable */ }
      }

      const d = data || {}
      const monitor = d.monitor || null
      const exposure = d.exposure || null
      const hidden = Boolean(d.hidden)
      const level = exposure ? exposure.level : null
      const unhealthy = level === 'high' || level === 'critical'
      const badgeText = hidden ? (unhealthy ? T.partial : T.clean) : T.dirty
      const badgeColor = hidden
        ? (unhealthy ? 'var(--dsw-alias-state-warn-primary)' : 'var(--dsw-alias-state-success-primary)')
        : 'var(--dsw-alias-state-error-primary)'

      return h('div', { className: 'eg-root' },
        h(Styles),
        h('div', { className: 'eg-inner' },
          h('div', { className: 'eg-head' },
            h('span', { className: 'eg-mark' }, mark(30, hidden)),
            h('div', { className: 'eg-titles' },
              h('div', { className: 'eg-title' }, T.title),
              h('div', { className: 'eg-sub' }, `${T.subtitle} · UI rev10`)),
            h('div', { className: 'eg-head-right' },
              h('span', { className: 'eg-badge', style: { color: badgeColor, borderColor: badgeColor } },
                h('span', { className: 'eg-dot', style: { background: badgeColor } }),
                badgeText),
              h('button', {
                className: 'eg-btn eg-btn-quiet', onClick: () => refresh(), disabled: Boolean(busy),
              }, T.refresh))),

          error ? h('div', { className: 'eg-err' }, `${T.unreachable}: ${error}`) : null,
          !data ? h('div', { className: 'eg-empty' }, T.noData) : null,

          !hidden && data
            ? h('div', { className: 'eg-warn' }, T.notHiddenHint)
            : null,

          h('div', { className: 'eg-grid' },
            h(Card, {
              label: T.trueEgress,
              meta: d.directGeo && d.directGeo.country ? `${d.directGeo.country}${d.directGeo.city ? ` · ${d.directGeo.city}` : ''}` : null,
            }, d.directIp || '—'),
            h(Card, {
              label: T.currentEgress,
              meta: d.upstream ? `via ${d.upstream}` : null,
            }, d.egressIp || '—'),
            h(Card, {
              label: T.gateway,
              meta: d.curlFlag || null,
            }, d.gateway || T.noGateway),
            h(Card, {
              label: T.monitor,
              meta: monitor
                ? `${monitor.samples} ${T.samples} · ${monitor.events.length} ${T.events}`
                : null,
            }, monitor ? (monitor.running ? T.running : T.stopped) : '—'),
            h(Card, {
              label: T.tunnelMode,
              meta: d.tunnel
                ? (d.tunnel.mode === 'global' ? T.modeGlobal : d.tunnel.mode === 'rule' ? T.modeRule : d.tunnel.mode)
                : null,
            }, d.tunnel ? (d.tunnel.mode || '—') : '—'),
            h(Card, {
              label: T.stunGuard,
              meta: d.stunGuard ? `${d.stunGuard.rules ? d.stunGuard.rules.length : 0} rules` : null,
            }, d.stunGuard ? (d.stunGuard.blocked ? T.guarded : T.unguarded) : '—'),
            h(Card, {
              label: T.tunCard,
              meta: d.tunState && d.tunState.routing ? T.tunRouted : null,
            }, d.tunState ? (d.tunState.routing ? T.tunRouted : T.tunNotRouted) : '—')),

          h('div', { className: 'eg-actions' },
            h('button', {
              className: 'eg-btn eg-btn-primary',
              disabled: Boolean(busy),
              onClick: () => act('/hide', { profile: 'auto', monitor: true }),
            }, busy === '/hide' ? T.busy : (hidden ? T.rehide : T.hide)),
            h('button', {
              className: 'eg-btn', disabled: Boolean(busy),
              onClick: () => act('/scan', { include_headers: true, include_ipv6: true }),
            }, busy === '/scan' ? T.busy : T.scan),
            h('button', {
              className: 'eg-btn', disabled: Boolean(busy),
              onClick: () => act('/rotate', { group: 'GLOBAL' }),
            }, busy === '/rotate' ? T.busy : T.rotate),
            h('button', {
              className: 'eg-btn', disabled: Boolean(busy),
              onClick: () => act('/watch', { action: monitor && monitor.running ? 'stop' : 'start' }),
            }, busy === '/watch' ? T.busy : (monitor && monitor.running ? T.watchOff : T.watchOn)),
            h('button', {
              className: 'eg-btn', disabled: Boolean(busy),
              onClick: () => act('/tunnel', { action: d.tunnel && d.tunnel.mode === 'global' ? 'rule' : 'global' }),
            }, busy === '/tunnel'
              ? T.busy
              : (d.tunnel && d.tunnel.mode === 'global' ? T.restoreRule : T.forceGlobal)),
            h('button', {
              className: 'eg-btn eg-btn-danger', disabled: Boolean(busy),
              onClick: () => act('/unhide', { restore_mode: 'rule' }),
            }, busy === '/unhide' ? T.busy : T.unhide),
            h('button', {
              className: 'eg-btn eg-btn-quiet', disabled: Boolean(busy),
              onClick: () => act('/counterrecon', { action: 'start' }),
            }, busy === '/counterrecon' ? T.busy : T.counterrecon),
            h('button', {
              className: 'eg-btn', disabled: Boolean(busy),
              onClick: () => act('/guard', { action: d.stunGuard && d.stunGuard.blocked ? 'unblock' : 'block' }),
            }, busy === '/guard' ? T.busy : (d.stunGuard && d.stunGuard.blocked ? T.unguard : T.guard)),
            h('button', {
              className: 'eg-btn', disabled: Boolean(busy),
              onClick: () => act('/tun', { action: d.tunState && d.tunState.enabled ? 'off' : 'on' }),
            }, busy === '/tun' ? T.busy : (d.tunState && d.tunState.enabled ? T.tunOff : T.tunOn))),

          last ? h('div', { className: last.json && last.json.ok === false ? 'eg-err' : 'eg-note', style: { marginBottom: '14px' } },
            `${T.result} · ${last.path} — `,
            last.json && last.json.summary ? last.json.summary : null,
            last.json && last.json.verdict ? ` ${last.json.verdict}` : null,
            last.json && last.json.note ? ` ${last.json.note}` : null,
            last.json && last.json.warn ? ` ${last.json.warn}` : null,
            last.json && last.json.reason ? ` ${last.json.reason}` : null,
            last.json && last.json.error ? ` ${last.json.error}` : null) : null,

          d.counterrecon
            ? h('div', { className: 'eg-card-lg' },
                h('div', { className: 'eg-sec-title' },
                  T.counterrecon,
                  h('span', { className: 'eg-count' }, `${d.counterrecon.hits} ${T.probeHits}`)),
                h('div', { className: 'eg-note', style: { marginBottom: '8px' } }, T.probeHint),
                h('div', { className: 'eg-code' },
                  h('a', {
                    className: 'eg-code-text', href: d.counterrecon.url,
                    target: '_blank', rel: 'noreferrer', style: { color: 'var(--dsw-alias-brand-primary)' },
                  }, d.counterrecon.url),
                  h('button', {
                    className: 'eg-btn eg-btn-quiet', disabled: Boolean(busy),
                    onClick: () => act('/counterrecon', { action: 'report' }),
                  }, busy === '/counterrecon' ? T.busy : T.report)))
            : null,

          h('div', { className: 'eg-card-lg' },
            h('div', { className: 'eg-sec-title' },
              T.exposure,
              exposure ? h('span', { className: 'eg-count' }, `${T.findings} · ${(exposure.findings || []).length}`) : null),
            exposure
              ? h('div', { className: 'eg-ring' },
                  h(Ring, { score: exposure.riskScore, level }),
                  h('div', { style: { minWidth: 0, flex: 1 } },
                    h('div', {
                      style: {
                        fontSize: 13, fontWeight: 620, marginBottom: 4,
                        color: LEVEL_COLOR[exposure.level] || 'var(--dsw-alias-label-primary)',
                      },
                    }, `${String(exposure.level || '').toUpperCase()} · ${exposure.route || ''}`),
                    (exposure.findings || []).length === 0
                      ? h('div', { className: 'eg-empty' }, '—')
                      : (exposure.findings || []).map((f, i) => h('div', { className: 'eg-row', key: `${f.id}-${i}` },
                          h('span', { className: 'eg-sev', style: { color: SEVERITY_COLOR[f.severity] || 'inherit' } }, f.severity),
                          h('div', { className: 'eg-row-body' },
                            h('div', { className: 'eg-row-title' }, f.title),
                            f.detail ? h('div', { className: 'eg-row-detail' }, f.detail) : null)))))
              : h('div', { className: 'eg-empty' }, T.noExposure)),

          h('div', { className: 'eg-card-lg' },
            h('div', { className: 'eg-sec-title' },
              T.timeline,
              monitor ? h('span', { className: 'eg-count' }, `${monitor.samples} ${T.samples}`) : null),
            monitor && monitor.events && monitor.events.length
              ? monitor.events.slice().reverse().map((e, i) => h('div', { className: 'eg-row', key: `${e.at}-${i}` },
                  h('span', { className: 'eg-sev', style: { color: SEVERITY_COLOR[e.severity] || 'inherit' } }, e.severity),
                  h('div', { className: 'eg-row-body' },
                    h('div', { className: 'eg-row-title' }, e.message),
                    e.from ? h('div', { className: 'eg-row-detail' }, `${e.from} → ${e.ip}`) : null),
                  h('span', { className: 'eg-time' }, String(e.at || '').slice(11, 19))))
              : h('div', { className: 'eg-empty' }, T.noEvents),
            monitor && monitor.logPath
              ? h('div', { className: 'eg-meta' }, `${T.logPath}: ${monitor.logPath}`)
              : null),

          d.gateway
            ? h('div', { className: 'eg-card-lg' },
                h('div', { className: 'eg-sec-title' }, T.usage),
                h('div', { className: 'eg-code' },
                  h('span', { className: 'eg-code-text' }, `curl ${d.curlFlag || `--proxy ${d.gateway}`} https://TARGET/`),
                  h('button', {
                    className: 'eg-btn eg-btn-quiet',
                    onClick: () => copy(`curl ${d.curlFlag || `--proxy ${d.gateway}`} https://TARGET/`),
                  }, copied ? T.copied : T.copy)))
            : null))
    }

    return {
      inject: ['slots'],
      apply(ctx) {
        ctx.slots.inject('sidebar.panellist', () => ctx.slots.register({
          name: 'sidebar.panellist',
          id: 'opsec-egress',
          order: 6,
          label: () => T.title,
        }, SidebarIcon))

        ctx.slots.inject('main', () => ctx.slots.register({
          name: 'main',
          key: 'opsec-egress',
        }, Panel))
      },
    }
  },
})
