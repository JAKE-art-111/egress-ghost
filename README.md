# Egress Ghost — 出口伪装与暴露面监控

> 一个 DeepSeek Harness 插件：把"我的出口 IP 是什么"变成一件**可测量、可验证、可回滚**的事。

给 Harness 加一条**可控出口**，并持续证明它没漏。

隐藏 IP 不是一个开关，是一个要反复证明的断言。这个插件的每个工具返回的都是**实测路由**，不是配置意图：

- 先量出这台机器真实的直连出口 IP；
- 再逐个端口验证代理端点（端口在听不等于能承载流量，必须用出口 IP 验证）；
- 起一个本地 egress 网关，让整个会话共用一条隐藏通道；
- 按间隔采样出口 IP，把「漂移 / 回落真实 IP / 分流 / 采样中断」记成事件并落盘。

## 安装

包名：**`dsh-egress-ghost`**（DSH 插件命名约定 `dsh-` 前缀）

```bash
git clone https://github.com/JAKE-art-111/egress-ghost.git
```

这是一个 Harness **bundle**（Host 插件 + Web 面板），用插件管理器以本地目录安装：

```
plugin_manager install_bundle("D:/path/to/egress-ghost")
```

发布到 npm 之后也可以直接按包名安装：

```
plugin_manager install_bundle("dsh-egress-ghost")
```

依赖：Node.js 20+、Clash Verge / mihomo（可选，用于隧道与节点轮换）。除 `react`（由 Harness 浏览器运行时提供）外**无第三方依赖**。

兼容范围：`dsh >=0.2.0-rc.1 <0.3.0-0`（已在 `0.2.1-rc.2` 上实测）。

## 它解决什么问题

大多数"隐藏 IP"的工具只回答"我连上了代理吗"，而这个插件回答三个更难的问题：

1. **目标站实际看到的是哪个 IP？** —— 多源验证，不信任单个回显站。
2. **哪些旁路还在漏？** —— XFF、IPv6、DNS、QUIC、WebRTC，逐条实测。
3. **漏了能不能马上发现？** —— 持续采样，回落真实 IP 立刻记事件。

## 为什么一开始「访问国内站点还是自己的 IP」

代理端口本身不决定任何事。mihomo 在 **rule** 模式下把国内流量交给 DIRECT：

```yaml
mode: rule
- DOMAIN-SUFFIX,cn,DIRECT
- DOMAIN-SUFFIX,ipip.net,DIRECT
- GEOIP,CN,DIRECT          # 所有国内 IP 直接放行
- MATCH,狗狗加速.com
```

于是隧道只覆盖了境外目标——`ipify` 看到代理 IP，`myip.ipip.net` 看到的仍是 `203.0.113.42`。何况这个配置里 `external-controller: ''`，控制器是关的，常规 API 根本切不了模式。

**修复方式**：Clash Verge 在 Windows 上把控制器挂在命名管道 `\\.\pipe\verge-mihomo-production-*`（而不是 TCP），插件直接连管道下发模式切换：

- `PATCH /configs {"mode":"global"}` 生效；
- `PUT /configs` 会返回 204 但**什么都不改**——这是 mihomo v1.19.33 的实际行为，也是第一次尝试看似成功却无效的原因。

现在 `egress_hide`（面板上的「一键隐藏」）在挂隧道之后会自动把 `rule` 切成 `global`，然后用国内回显站实测确认：

| 路径 | 国内站点看到的 IP |
|---|---|
| 浏览器（系统代理 → 7897） | `198.51.100.10`（美国 旧金山） |
| 插件网关 `127.0.0.1:8899` | `198.51.100.10` |
| 直连对照（不走代理） | `203.0.113.42`（真实，正常） |

## 分流会被重置

Clash Verge 每次重载配置（切节点、换订阅、重启内核）都会把 `mode` 写回 `rule`，隧道对国内目标随即失效。所以：

- 每次 `egress_hide` 都会重新检查并纠正；
- `egress_watch` 每轮采样同时测国内出口，一旦回落到真实 IP 立刻记 `critical: domestic-bypass` 事件；
- `egress_tunnel` 可单独查看/切换模式（`status` / `global` / `rule`）。

## 反侦察自检（`egress_counterrecon`）

站在对手位置攻自己：在本机起一个探针站扮演恶意目标，记录它能观察到的每一样东西，并执行真实的去匿名化手段。

```
egress_counterrecon(action='start')   → 返回 http://127.0.0.1:PORT/?t=TOKEN
# 用浏览器打开那个地址，页面自动采集并回连
egress_counterrecon(action='report')  → 评分 + 逐条证据 + 修复建议
egress_counterrecon(action='stop')    → 关闭探针并释放端口
```

探针页会采集：User-Agent / platform / 语言列表 / CPU 核数 / 内存 / 屏幕参数 / WebGL 渲染器 / Canvas 渲染差异 / **WebRTC ICE 候选（含 STUN 反射）**，服务器端同时记录 remote 地址、请求头与 HTTP 版本。

判定分四档，只有真能定位到人的才升高危：

| 通道 | 说明 |
|---|---|
| `webrtc-real-ip` | STUN 反射地址 == 真实出口 IP → **critical**。HTTP 代理只代理 TCP，WebRTC 走 UDP，隧道对它完全无效 |
| `tz-mismatch` | 浏览器时区与出口归属国矛盾（如出口 US、时区 Asia/Shanghai）→ **high**，一对照就穿帮 |
| `lang-mismatch` | `navigator.languages` 与出口国不符 → medium，语言列表几乎不改，可长期关联 |
| `device-fingerprint` | WebGL/Canvas/屏幕/核数组合稳定 → medium，换 IP 换不掉同一台机器 |
| `webrtc-none` | ICE 没交回任何候选，说明这条路被挡住 → **info（好消息）** |

### 本机实测结果

```
出口 198.51.100.10 (US)   真实 203.0.113.42   评分 100 / critical
- info    webrtc-none        ICE 无候选，STUN 反射这条路走不通（Edge 策略挡住）
- high    tz-mismatch        时区 Asia/Shanghai vs 出口 US
- medium  lang-mismatch      zh-CN vs 出口 US
- medium  device-fingerprint 8 个高熵字段，跨会话稳定
```

**结论：IP 藏住了，人没藏住。** 换节点只换了网络层身份，时区、语言、设备指纹这三样仍然稳定指回同一台机器。

## 侧边栏面板

插件在侧边栏图标栏（和「插件市场」同一排）注册了一个入口，点击后中央面板显示：

- **真实直连出口 / 当前出口 / 本地网关 / 出口监控 / 隧道模式** 五张实时卡片；
- 动作按钮：**一键隐藏 · 全量体检 · 换出口 IP · 开关监控 · 强制全局/恢复分流 · 反侦察 · 解除伪装**；
- **暴露面评分环**与逐条 findings；
- **出口事件时间线**（漂移、回落真实 IP、分流、采样中断）；
- 反侦察开启时显示探针 URL 与「出报告」按钮；
- 可直接复制的 `curl --proxy` 命令。

面板不复制任何探测逻辑，它读 Host 的同源路由：

| 方法 | 路径 | 作用 |
|---|---|---|
| GET | `/api/opsec-egress/state` | 内存态快照，不触发网络探测，面板每 3 秒轮询 |
| POST | `/api/opsec-egress/hide` | 等价 `egress_hide` |
| POST | `/api/opsec-egress/scan` | 等价 `egress_scan` |
| POST | `/api/opsec-egress/rotate` | 等价 `egress_rotate` |
| POST | `/api/opsec-egress/watch` | 等价 `egress_watch` |
| POST | `/api/opsec-egress/tunnel` | 等价 `egress_tunnel` |
| POST | `/api/opsec-egress/unhide` | 等价 `egress_unhide` |
| POST | `/api/opsec-egress/counterrecon` | 等价 `egress_counterrecon` |
| GET | `/api/opsec-egress/health` | 自检 |

> 浏览器插件图（client bundle）由 Harness 在启动时构建，新增 bundle 的界面部分需要**重启 DSH 后**才会出现在侧边栏。Host 侧工具与 HTTP 路由即时生效。

## 工具

| 工具 | 作用 |
|---|---|
| `egress_scan` | 全量体检：真实出口、可用代理端点、Clash 控制器、XFF/IPv6/DNS/Tor 暴露面，输出风险评分与逐项证据 |
| `egress_hide` | 一键隐藏：发现并验证上游 → 起本地网关 → 复核出口确实变了 → 切 global → 可选开监控 |
| `egress_unhide` | **解除伪装**：停监控、关网关、恢复分流、复核出口已回到真实 IP |
| `egress_watch` | 会话出口监视器：`start` / `stop` / `status` / `tail`，JSONL 轨迹落在 `~/.opsec-egress/egress.jsonl` |
| `egress_rotate` | 通过 Clash/mihomo 控制器切节点换出口 IP，并复核切换前后出口不同 |
| `egress_tunnel` | 查看/切换分流模式（`status` / `global` / `rule`），并用国内回显站实测判定 |
| `egress_counterrecon` | **反侦察**：起本地探针站扮演恶意目标，用 WebRTC STUN / 时区矛盾 / 设备指纹溯源自己 |
| `egress_request` | 通过隐藏通道发请求（`via=gateway\|upstream\|direct`），用于对照实验 |

### 「恢复分流」不是失败

`egress_tunnel action=rule` 会让国内流量回到直连——**这是该模式的预期结果**。早期版本把「检测到国内泄漏」当成 `ok:false`，于是功能明明成功却显示失败。现在：

- `ok` 只看切换是否 `applied`；
- rule 模式下返回 `expectedLeak: true` 并说明这是预期行为；
- 只有 global 模式下仍泄漏才算故障。

### 解除伪装做了什么

1. 停止出口监控（清掉采样器，面板事件不再累积）；
2. 关闭本地网关并释放端口（实测 `8899` 立即不再监听）；
3. 把 mihomo 从 `global` 恢复成 `rule`（`restore_mode=keep` 可保留当前模式）；
4. 重新实测直连出口，返回真实 IP；
5. 清空 `hidden` 状态，面板回到「裸奔中」。

解除之后，面板之外的任何工具和浏览器都从真实出口发出，不留隧道监听。

## 典型用法

```
egress_hide()                                  # 自动发现 Clash 混合端口，起网关 + 开监控
egress_scan()                                  # 看暴露面：XFF / IPv6 旁路 / DNS / Tor
egress_rotate(group='GLOBAL', prefer='日本')    # 换一个出口 IP
egress_watch(action='tail')                    # 读回漂移轨迹
```

网关一旦建立，任何工具都可以用：

```
curl --proxy http://127.0.0.1:PORT https://TARGET/
$env:HTTPS_PROXY='http://127.0.0.1:PORT'
```

网关端口由每次 `egress_hide` 的返回值给出；请求 8899 被占用时会自动改用空闲端口并如实报告。

## 判定规则（这套规则是为了不骗自己）

- **v4/v6 分开统计**：一个服务用 IPv6 回答不算「出口不一致」。
- **请求头基线对比**：回显站自身 CDN 会注入 `X-Forwarded-For` / `Via`。所以同一个站直连测一次、隧道测一次，只有**因隧道而新增的跳数**才算代理签名。
- **出口 IP 出现在 XFF 里是预期行为**：远端记录它的对端，不构成泄漏；只有真实 IP 出现才是 critical。
- **IPv6 旁路**用「隧道内 v6 地址 == 本机 v6 地址」判定，而不是「v6 请求能不能通」。
- **直连基线不报泄漏**：未挂隧道时看到自己的 IP 是算术，不是漏洞，单独标为 `direct-baseline`。
- **握手超时**：接受 TCP 但不说话的端口（DNS/HTTP-only 监听）会挂死 SOCKS5/CONNECT，因此握手有独立 deadline。
- **控制器与数据通道可能是两个实例**：切换一个不承载流量的实例的节点，什么都不会变。所以先证明哪个端口真的在跑流量，证明不了就明说。

## 实测记录（本机，2026-11-28）

| 项目 | 结果 |
|---|---|
| 真实直连出口 | `203.0.113.42`（中国 某地 移动），7/8 源一致 |
| Clash Verge 混合端口 | `7897`，http 与 socks5 均可用，出口 `198.51.100.10` |
| mihomo 控制器 | `http://127.0.0.1:19097`（v1.19.33，GLOBAL selector，63 节点） |
| 网关验证 | `curl --proxy http://127.0.0.1:PORT` → `198.51.100.10` |
| 暴露面评分（隧道） | `clean / 0`，XFF 只含出口 IP，IPv6 经隧道，出口非 Tor |
| 漂移状态机 | baseline → drift → exposed 三分支全部命中，JSONL 落盘正常 |

## 已知限制

1. 本机 `7897` 实例（真正承载流量的那台）**没有开放 external-controller**；`19097` 那台的节点切换不影响 `7897` 的出口。`egress_rotate` 会准确报告这一点。要真正轮换，需要给 `7897` 对应的实例开启 external-controller 并在 Verge 设置里固定端口。
2. 插件热重载会重建状态：网关端口会变，旧网关监听在当前 DSH 进程内不会自动释放（重启后恢复）。
3. 直连出口探不到时（网络受限），只能确认通道可用，无法用「是否变化」判定隐藏是否生效——报告里会写清楚。

## License

MIT © [JAKE-art-111](https://github.com/JAKE-art-111)

---

**免责声明**：本工具用于自我保护与授权测试环境下的出口验证。使用者需自行确保对所操作的网络与设备拥有合法权限。
