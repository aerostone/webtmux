# WS 瞬断恢复与连接诊断

## 问题与证据

2026-12-09 本机 `/tmp/webtmux-logs/2026-12-09.log` 中有 124 次已结束的 WS 连接，其中 69 次持续 5～6 秒，本机和 SSH 会话均有发生；服务 `NRestarts=0`，线上 `ws_timeout_sec=0`。旧日志缺少关闭原因，不能据此认定每次短连接都由同一因素造成。

前端存在后台 5 秒主动断连、每次连接前 `term.clear()`、页面隐藏时仍可安排重试、每次收到 ready 就清零退避次数的行为。隔离执行原始脚本已复现。服务端写入超时为 2 秒，pong 等待为 60 秒；这些时间独立于 `ws_timeout_sec`。

## 修复范围与行为

修改终端 WS、连接事件记录、前端连接生命周期和连接日志界面，并补充回归测试；沿用现有 `webtmux.v2` 协议。登录有效期、会话排他策略和 SSH 凭据策略保持现有语义。

| 项目 | 修复后行为 |
| --- | --- |
| 短暂切后台 | 保留 WS；后台满 60 秒才主动释放 attach；浏览器冻结时定时器可能延后执行 |
| 网络瞬断 | 已就绪的连接首次重试等待 200～300 ms；直接重连，不先执行 SSH 会话列表查询 |
| 连续失败/抖动 | 等待约 0.25、1、2、4、8、16、32、60 秒，带随机抖动，最终不超过 60 秒；最多 20 次自动尝试 |
| 稳定判定 | 连续就绪 30 秒后才清零重试次数；短暂连上不会重置退避 |
| 隐藏/离线 | 暂停自动重试，不消耗尝试次数；回到前台/online 后恢复；已有 OPEN/CONNECTING 连接不重复创建 |
| 建连卡住 | 45 秒仍未 ready，按建连超时释放前端引用并重试；首次握手失败的 REST 检查上限 8 秒 |
| 半开连接 | 前台每 30 秒、回前台及 online 时发送应用层 ping；10 秒未收到匹配 pong 则恢复连接，不等待浏览器迟到的 close 事件 |
| 服务端容错 | 写入及控制 ping 超时从 2 秒增至 10 秒；原生 ping 间隔 30 秒，pong 等待从 60 秒增至 180 秒 |
| 终端画面 | 同一 host/session 重连保留 xterm 实例和画面，先提交最后一批已收数据，旧连接回调不会污染新连接 |
| 非暂态关闭 | 登录过期进入登录流程，会话不存在返回会话列表；被新连接替换时停止自动抢连，可手动重新连接；无需整页 reload |

延长后台保留和写入时间会延长慢链路资源占用。后台 60 秒释放、10 秒写入超时及已有接收合帧 1 MiB 上限仍限制积压；这不是无界缓存。

本次没有实现 PTY 保活续传或屏幕快照 diff。重连仍会重新 attach tmux，因此 tmux 可能重绘当前屏幕；改善的是额外清空和整页刷新，以及短暂切后台造成的无谓重连。不能通过比较/丢弃 ANSI 数据块实现可靠的屏幕去重。

## 可观测性

服务端在就绪及关闭路径写 INFO 日志，覆盖提前 return 的失败路径。关闭日志在第一个关闭原因确定时只记录一次，例如：

```text
ws ready: connection_id=42 host="local" session="$0" ready_ms=18
ws closed: connection_id=42 host="local" session="$0" status=failed reason=WS_NETWORK_LOST close_code=1011 duration_ms=5276 ready_ms=18 input_bytes=21 output_bytes=4096
```

`close_code` 是服务端关闭处理使用的 WS 码；网络丢失会使用 1011，不应把它当作浏览器一定收到的码。字节计数表示服务端已读写的字节，不代表浏览器渲染确认。

| reason | 含义 |
| --- | --- |
| CLIENT_HIDDEN | 页面后台宽限期结束，主动释放 |
| CLIENT_RELEASED | 浏览器切换目标或手动重连 |
| CLIENT_IDLE_TIMEOUT | 配置的数据空闲超时 |
| CLIENT_RENDER_BACKLOG | 浏览器接收合帧积压超限 |
| CLIENT_PROBE_TIMEOUT | 浏览器应用层探测或建连超时 |
| WS_NETWORK_LOST | 未完成正常 WS 关闭握手的网络断开 |
| WS_TIMEOUT | 服务端 ping 写入失败或 pong 等待超时 |
| WS_WRITE_FAILED | 服务端向浏览器写入失败或超过 10 秒 |
| REPLACED | 同一会话被新连接接管 |
| AUTH_EXPIRED | 登录过期或连接取消 |

SSH attach/退出错误继续使用已有错误码，例如 SSH_UNAVAILABLE、VAULT_LOCKED。原因存在并发竞争时只记录最先触发的原因；后续新连接可能先将旧连接标记 REPLACED。

前端环形缓冲保存本页最近 120 条连接元数据：连接/就绪/关闭、重试等待和暂停、页面可见性、online/offline、探测 RTT、稳定判定；连接编号关联服务端记录。握手前尚无服务端编号的事件为 null。缓冲会随页面重新加载清空。

打开“主机与工具菜单 → 连接日志 → 导出诊断”，得到 JSON：

- 最近成功获取的服务端快照（与当前主机筛选一致，服务端内存事件最多 200 条，重启清空）。
- 本页最近 120 条浏览器事件，以及本版本的重连策略参数。
- 不导出 Cookie、口令、SSH 地址/私钥、原始错误文本、终端内容。

服务端文件日志仍使用现有按天轮转和保留期限，默认保留 3 天；查看实时关闭原因：

```bash
journalctl --user -u webtmux -f | rg 'ws (ready|closed):'
rg 'ws closed:' /tmp/webtmux-logs/*.log
```

若再次出现短连接，可先按 reason 聚合，再将导出 JSON 的 connection_id 与文件日志中的同编号、时间对应，判断是后台策略、真实网络抖动、心跳、渲染积压还是 SSH 断开，之后再调参数。

## 验证

- `node --test scripts/tests/reconnect.test.cjs`：11 个状态序列测试，覆盖后台宽限、瞬断、退避、离线暂停、半开探测、迟到关闭回调、建连超时、认证/接管阻断、重试上限和最后一批 ANSI 数据提交。
- `go test -race ./... -count=1`：通过；最后调整关闭原因回显和持久日志后，`go test -race ./internal/server -count=1 -timeout=3m` 及新增关闭握手断言的定向竞态测试均通过。
- `go vet ./...`、`go build -o <临时目录>/webtmux-final ./cmd/webtmux`、内联/独立 JS 语法检查、`git diff --check`：通过。
- 真实本机 tmux + WS 测试：直接切断 TCP 后重新连接，能继续输入/输出；连接编号不同，原连接有关闭原因，恢复后仅一个活动连接。应用层 ping/pong、接管关闭码、原因脱敏均有回归。
- Chromium 使用独立测试服务、独立 tmux socket：短断线约 300 ms 后启动重连，保持同一个终端实例且清理次数为 0；切到另一标签页 6.5 秒后返回，连接编号不变，探测 RTT 约 1 ms。
- 390×844 下日志弹窗无页面或弹窗横向溢出；实际生成的诊断 JSON 包含服务端/浏览器事件、关联编号、关闭码与策略字段。

## 现网部署

用户授权后，已于 2026-12-09 22:48:49（UTC+8，服务主机时间）构建并原子替换 `/home/aerostone/.local/bin/webtmux`，随后重启用户级 `webtmux.service`。

- 服务状态 `active/running`，自动重启次数为 0；运行中的二进制内容与安装文件一致。
- 本机 `/health` 和公网 `https://codex-web.tun.v2ox.cn/health` 均返回 200。
- 本机实际提供的 HTML（含 base path 注入）和 `connections.js` 与本次工作区内容一致。
- 现有 tmux 会话 `$0 / 0` 在重启前后均存在；现网配置和环境文件未修改。
- 旧二进制备份：`/home/aerostone/.local/bin/.webtmux-release.fHJu5r/webtmux.previous`。如需回滚，应先复制到同目录临时文件，再原子替换安装路径并重启用户服务。

已打开的浏览器页面需要重新加载一次，才能使用新的前端重连策略。部署验证使用健康和静态资源接口，未登录现网或接管用户终端。
