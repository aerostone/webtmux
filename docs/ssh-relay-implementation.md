# SSH relay 首版实施记录

日期：2026-12-04。范围：`docs/ssh-relay-design.md` 的直连 SSH、单一可信管理员方案。首版及后续 Vault 实现已完成；尚未部署，未配置业务主机。各阶段的实现和验证记录如下。

## 完成内容

- 保留本机后端，引入主机注册表与本机/SSH 共用 Backend、Terminal 契约；终端编排从 server.go 拆到 terminal.go。
- 按 host ID 查询、创建、连接、删除会话，使用主机 + tmux session ID 管理排他连接；旧本机 API 与旧 WS 字节协议继续支持。
- SSH 使用固定目的地、解析 IP 准入、严格 known_hosts、专用私钥/可选口令文件，支持远端 PTY 和窗口缩放。每个操作独立 transport，超时或取消时释放连接和额度。
- WS v2 区分文本控制与二进制终端流，限制单帧与慢客户端；到期连接关闭，注销撤销旧 Cookie；relay 模式要求 HTTPS 和精确 Origin。
- 页面增加主机选择与固定目标标识，切换时丢弃旧回调和输入，限制自动重试；远端模式隐藏本机文件与监控功能。
- 文件接口保护 SSH 凭据、可信主机记录、应用 YAML/同目录秘密文件、认证目录和 TLS key，并保护其祖先目录免于删除；此规则不构成对同用户本机终端管理员的隔离。
- 增加配置样例和使用指南，支持服务终止信号下的连接关闭。

## 测试先行与验证

沿用既有 Go 测试目录，没有引入任务队列。记录到的 RED 包括：配置测试因缺少 RelayConfig/SSHHost 失败；SSH 安全测试因缺少校验与 Registry 失败；主机接口返回 404；v2 终端握手返回 400；凭据路径测试缺少保护函数；认证测试缺少撤销与到期接口。实现后对应测试通过。纯代码搬移先以既有本机测试验证，不为搬移创建重复行为测试。

- 基线：`go test ./...` 通过。
- 全量回归：`go test ./...`、`go test -race ./... -count=1`、`go vet ./...`，均退出码 0。
- 依赖检查：`go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...`。
- 构建：`go build -o /tmp/webtmux-relay-final ./cmd/webtmux`，避免替换工作区或现网运行中的二进制。
- 前端：Node.js `--check` 验证页面内联脚本；agent-browser 使用独立浏览器会话，在桌面和 390×844 视口测试。

核心自动化覆盖：

| 范围 | 证据文件 |
|---|---|
| 配置默认值、危险 origin、重复/保留主机 ID、错误凭据引用和目的范围 | `internal/config/relay_test.go` |
| IP/映射地址准入、固定命令引用、带特殊字符的显示名、私钥权限 | `internal/relay/relay_test.go` |
| 正确/错误/未知 host key、加密私钥、握手和命令取消、额度释放 | `internal/relay/ssh_test.go` |
| SSH 下真实 tmux 创建/列表/缩放/输入/关闭保留会话/删除 | `internal/relay/ssh_tmux_test.go` |
| 本机 v2 输入与连接替换 | `internal/server/terminal_test.go` |
| 两台远端同名会话并存、同主机替换、拒绝外站/缺失 Origin | `internal/server/relay_ws_test.go` |
| Host API 认证/参数验证、凭据路径与 symlink、祖先删除、注销撤销 | `internal/server/relay*_test.go` |

实际 OpenSSH 联调使用回环地址上的临时 sshd、临时用户/主机 key 和独立 tmux socket，没有读取个人 SSH key，也没有访问默认 tmux 会话。浏览器验证本机与 SSH 主机切换、远端终端首帧和键盘输入、远端插件能力提示，以及手机布局。OpenSSH 会处理 exec 命令中的控制字符；联调发现制表符分隔不可可靠传递，已改为固定字段在前、名称在最后的分隔格式，名称仍允许分隔符。

## 依赖安全修复

初次 govulncheck 报告了 relay 新增 SSH 路径可达的 GO-2026-6354、GO-2026-6355，以及 WebSocket 依赖中的 GO-2026-6278。已升级：

- `golang.org/x/crypto`：v0.52.0 → v0.56.0。
- `github.com/gorilla/websocket`：v1.5.3 → v1.5.4-0.20240701034025-d67f41855da4。
- 相应更新 x/net、x/sys 和依赖校验值。

SSH 修复版本要求 Go 1.26，因此 go.mod、mise.toml 与 README 的最低版本同步更新为 1.26。修复后 govulncheck 报告 **0 个可达漏洞、0 个已导入包漏洞**；仍提示依赖模块中有 8 项未被本程序调用的漏洞，不能将扫描结果表述为所有依赖代码都没有漏洞。

扫描工具首次下载受 Go 官方代理/校验服务网络超时影响，随后使用 goproxy.cn 完成下载，保留模块校验，没有关闭 GOSUMDB。

## 实施范围与限制

本次仍是直连 SSH；ProxyJump、反向 agent、多用户授权、远端文件/监控不在首版内。断线不主动删除 tmux，但任务保留受远端 tmux 与登录清理策略影响。连接数/缓冲/超时采用设计的初始默认值；大型公网部署的并发和高输出压力场景尚无生产数据。

仓库没有 `.codestable/`。用户批准设计后采用现有 docs + Go 测试记录，不初始化独立工作流，也不声称运行过 Codestable 合规检查。所用工具链 Go 1.26.11；当前机器 race 检查可用。

最终检查：Go 构建、全量 race 测试、静态检查、前端语法和工作区 diff 检查均通过。浏览器与临时应用/sshd 已关闭，测试 tmux server 和临时密钥/配置已删除；现网服务未重启。

## 复核后优化（2026-12-05）

接续上次中断会话的代码复核，修复了四项终端体验与连接生命周期问题：

- 本机连接现在会清理精确 tmux session ID 的孤儿 attach，并按 Manager 的 `-L` socket 匹配，避免误杀其他 tmux server 的同 ID 连接。pgrep 搜索也匹配带 socket 参数的 tmux 命令行。
- 终端在服务端发来 `ready` 前禁用键盘输入；连接关闭后再次禁用，界面显示目标主机的等待状态。
- 删除会话前通过需已有登录 Cookie 的 `/api/auth/verify` 校验密码和可选 TOTP。该接口使用登录限流，不签发新 Cookie，因此不会触发登录流程对所有终端连接的清理。确认对话框按配置显示 TOTP 输入框。
- 会话列表只在页面可见且 Sessions 标签激活时每 10 秒轮询；同一主机的列表请求合并，tmux 选项至多每分钟刷新一次。

新增回归覆盖本机连接只清理同 socket 孤儿、凭据再确认不返回新 Cookie，以及确认后现有 WebSocket 仍可收发数据。验证命令和结果：

- Go 1.26.11：`go test ./... -count=1`、`go test -race ./... -count=1`、`go vet ./...`、`go build -o /tmp/webtmux-relay-fix ./cmd/webtmux` 均退出码 0。
- 从嵌入 HTML 提取脚本后运行 Node.js 24 `--check`，退出码 0；`git diff --check` 退出码 0。
- agent-browser 页面冒烟未运行：本机没有浏览器，Chrome 下载从 Google Storage 重试三次后超时。此前 2026-12-04 的桌面与移动布局浏览器验证仍按上文记录有效；本次没有复测 UI，也没有部署或连接业务主机。

## 内置 Vault（2026-12-05）

接续上一会话批准的方案，已用 `filippo.io/age` v1.4.0 实现内置 SSH 口令 Vault：

- `relay.vault_file` 指向服务用户拥有的 0700 专用目录中的 0600 age 密文；明文 `passphrase_file` 已拒绝，不会自动迁移或删除旧文件。
- 管理页面提供创建、解锁、锁定、设置/移除凭据口令、修改主密码和密文备份；密码输入不会写入 Web Storage，接口统一 `no-store`。
- 服务启动默认锁定；Vault 锁定、凭据更新、应用退出和注销会取消当前 SSH transport/命令，释放连接额度但不删除远端 tmux。解锁后使用新的凭据重新连接。
- 口令通过 age scrypt 工作因子 18 加密；主密码至少 12 个字符，进程重启后需要重新输入。备份仍是密文，忘记主密码无法恢复。
- 文件接口保护 Vault 文件、目录及祖先删除，拒绝符号链接和宽松权限；不把“同一服务用户的本机终端”误认为隔离边界。

新增验证：`internal/vault/vault_test.go` 覆盖加密往返、错误密码、密文篡改、原子写失败、主密码轮换、目录/符号链接权限和租约撤销；`internal/relay` 覆盖加密 SSH 私钥在锁定时拒绝、解锁后真实 SSH 认证、锁定中断连接并释放容量；`internal/server/vault_test.go` 覆盖认证、HTTPS/Origin、限流、备份和文件 API。Chrome 157 实际验证登录、创建 Vault、录入口令、锁定/解锁、管理页面和脚本加载；页面 axe 检查只报告现有 `user-scalable=no` viewport 可访问性问题，与本次 Vault 无关。

最终验证（Go 1.26.11）：`go test ./... -count=1`、`go test -race ./... -count=1`、`go vet ./...`、`go build -o /tmp/webtmux-vault-final ./cmd/webtmux`、`node --check internal/server/web/vault.js`、`git diff --check` 均通过。`govulncheck` 报告 0 个可达漏洞；仍有 8 个未被本程序调用的依赖模块漏洞。未部署，未连接业务主机。

## 提交前复核（2026-12-06）

Go 1.26.11 下重新运行 `go test -race ./... -count=1`，所有包通过；`go vet ./...`、构建到仓库外临时路径、Vault 脚本与所有内联脚本的 Node.js 语法检查、变更 Go 文件的 gofmt 检查和 `git diff --check` 均通过。本轮未重复浏览器联调或漏洞扫描，沿用上述已记录的结果；未部署。
