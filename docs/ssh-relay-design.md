# SSH relay：风险调研与设计草案

状态：首版已实现，尚未部署。设计日期：2026-12-04。实现前代码基线：`30474f0`。

原始设计保留在下文，当前可用配置与限制见 [SSH relay 使用指南](ssh-relay.md)，实现验证见 [实施记录](ssh-relay-implementation.md)。

建议将 webtmux 演进为统一入口：浏览器通过 HTTPS/WSS 连接 webtmux，webtmux 按主机清单访问本机 tmux 或通过 SSH 访问远端 tmux。远端只需已有的 sshd 和 tmux，无需部署 webtmux，也不暴露 tmux socket。

本草案暂按个人或单一可信管理员使用、webtmux 所在机器能直接连接远端 SSH 编写。网络拓扑尚待确认；跳板机和远端只能出站的情况见第 12 节。配置和接口均为拟议契约，不能用于当前版本。

## 1. 目标与边界

- 保留现有本机终端，通过主机选择器访问多个远端的 tmux 会话。
- 支持列出、创建、连接和删除远端会话，以及移动端按键、复制模式、窗口缩放和断线重连。
- 不同主机上的同名会话独立；任一主机故障不影响本机和其他主机。
- 浏览器只处理终端流和不含凭据的主机元数据；主机地址、SSH 用户、密钥和可信主机记录由服务端管理员配置。
- 第一版聚焦 tmux，不提供任意 SSH 地址连接、网页上传私钥、浏览器保存 SSH 密码、远端文件管理、远端系统监控、多租户权限或反向 agent。

**权限边界：**连接可交互 tmux，通常就能执行该远端 Unix 用户能够执行的任意命令。只开放 tmux 命令、隐藏删除按钮或使用独立 socket，都不能把这个终端变成安全沙箱。复用已有个人 tmux 必须以有权访问该 tmux socket 的用户连接；换成专用 Unix 用户后，通常无法直接访问原用户的会话。

本机终端同样赋予 webtmux 运行用户的权限。因此，第一版将有权使用本机终端的人视为可信管理员；若需给不同人开放不同主机，应重新设计用户身份、授权和凭据隔离，或按信任域拆分部署。

## 2. 当前代码与变化位置

| 代码证据 | 当前行为 | relay 需要的变化 |
|---|---|---|
| `internal/tmux/manager.go:26`、`:34`、`:82` | 单个本机 Manager，通过本机命令与 PTY 操作 tmux | 保留本机实现，增加 SSH 后端与主机注册表 |
| `internal/tmux/manager.go:75` | Resizable 含 Read/Write/Close、Resize、PID、Done | 保留流和回收契约；PID 只属于本机实现，不作为 SSH 接口要求 |
| `internal/server/server.go:34`、`:155` | Server 固定持有一个 `*tmux.Manager` | 按 host ID 查找后端 |
| `internal/server/server.go:595` | 排他连接按 session 名存储 | 按 HostID + SessionID 存储，按键串行替换 |
| `internal/server/server.go:656` | 每次连接调用本机 KillOrphan | 清理归属后端；远端连接不得触发本机进程扫描 |
| `internal/server/server.go:409` | 公共 `/api/config` 查询本机 mode-keys | 远端选项改为认证后的按主机查询；公共配置不得触发 SSH |
| `internal/server/server.go:167` | Origin 主要比较 Host，允许缺失 Origin，存在 AllowAllOrigins 开关 | relay 浏览器入口校验完整可信 Origin，拒绝宽松开关 |
| `internal/auth/session.go:118`、`internal/server/server.go:508` | Cookie 为签名时间戳；logout 清 Cookie 并关闭连接 | 新终端连接增加有效期检查和注销撤销，不能只靠握手认证 |
| `internal/server/filemanager.go:90` | 文件根目录默认包含服务用户整个家目录 | SSH 凭据目录必须从文件操作中排除，含 symlink/父目录操作 |
| `internal/server/system.go:33` | 监控本机 | 切到远端时显示能力边界 |
| `internal/server/web/index.html:489`、`:1566` | 当前会话只存名字，WS URL 只带 session | 状态改为 host ID + session ID + 显示名 |
| `internal/server/web/index.html:531`、`:1568` | 有重连次数限制，但 connect 会重置计数 | 自动重试与手动连接分开，收到健康数据后才重置退避 |

引用导航已使用 Astrolabe `find_refs` 核对 AttachSession、Resizable、PID、KillOrphan。当前 MCP 没有 `initial_instructions` 工具，已使用其公开的工具映射说明；引用结果标明使用索引解析，未声称完成 LSP 检查。项目目前没有 `.codestable/attention.md` 或合规检查器，本次只在既有 `docs/` 留存草案，不初始化另一套项目管理流程。

## 3. 技术路径比较

| 路径 | 适用性 | 代价与结论 |
|---|---|---|
| 本机 PTY 启动 OpenSSH 客户端 | 需要现成 `~/.ssh/config`、ProxyJump、硬件密钥时方便 | 增加 ssh 外部依赖；需约束用户配置、ProxyCommand、密码提示和子进程回收。可选方案 |
| Go `golang.org/x/crypto/ssh` | 与现有 Go 单二进制、流转发和超时管理匹配 | 需要自己管理握手、keepalive、PTY、关闭；默认不读取 OpenSSH config。**建议第一版采用** |
| 远端部署 agent，向 relay 建立出站连接 | 远端处于 NAT 后，只能主动向外连接 | 新增 agent 身份、注册、升级、吊销和路由生命周期。网络确实要求时另行设计 |

`go.mod` 已间接依赖 `golang.org/x/crypto v0.52.0`。实现时可将其提升为直接依赖，复用 `ssh` 与 `ssh/knownhosts`，无需引入完整 SSH 框架。已有依赖不代表已做安全版本评估；落地时再运行依赖漏洞检查，并核对目标 sshd 的算法兼容性，不默认打开弱算法。

## 4. 目标架构

图为目标设计；箭头表示调用，终端字节沿同一连接双向传输。

```mermaid
flowchart LR
    B["浏览器：主机选择与终端"] -->|HTTPS / WSS| A["webtmux：认证与会话路由"]
    A --> H["主机注册表：按 host ID 选择"]
    H --> L["本机后端"]
    H --> R["SSH 后端"]
    L -->|本机 PTY| T["本机 tmux"]
    R -->|SSH / 远端 PTY| S["远端 sshd 与 tmux"]
    R -->|读取| K["受保护的专用密钥与 known_hosts"]
```

浏览器与远端没有直接连接。webtmux 到远端的 SSH 可以跨公网、VPN 或私网，前提是有可达路由；不建议为了此功能将远端 SSH 无限制开放给公网。tmux Unix socket 不转成公共 TCP 服务。

### 后端职责

建议增加 `internal/relay/`，集中放主机注册表、后端接口和 SSH 实现；现有 `internal/tmux/` 继续负责本机 tmux。HTTP/WS 负责认证、主机选择、限流和流转发，不能包含 SSH 建连与命令拼接细节。

两个已确认的实现变体共用以下最小契约，不扩展成通用远程执行框架：

| 对象/操作 | 契约 |
|---|---|
| Host | 不可变 ID、显示名、类型 `local/ssh`、能力集合；连接地址与凭据属于服务端私有配置 |
| Session | 后端返回的 tmux session ID、显示名、窗口数、连接数 |
| SessionKey | 结构体 `{HostID, SessionID}`；不使用容易碰撞的字符串拼接 |
| Backend.List(ctx) | 返回本主机会话；错误与空列表分开 |
| Backend.Create(ctx, name) | 创建会话并返回 Session；超时结果可能未知，不自动重复创建 |
| Backend.Kill(ctx, sessionID) | 精确定位目标；不使用前缀或模糊匹配 |
| Backend.Attach(ctx, sessionID, size) | 返回 Terminal；ctx 控制本次终端连接生命周期 |
| Backend.Options(ctx) | 只读白名单选项，初期仅 mode-keys |
| Terminal | Read/Write/Close、Resize(cols, rows)、Done；Close 幂等，Done 表示本次连接已回收 |

tmux session ID 不是应用登录 SessionManager 的会话 ID。tmux ID 会在其 server 生命周期结束后失去意义，不能在删除/重建后按显示名自动连接到另一个会话。

## 5. 安全风险与对应设计

下表是新增能力的威胁模型与落地优先级，不是对当前项目出具的漏洞定级。已经核实的代码行为与条件性风险分开描述。

| 优先级 | 风险与触发条件 | 设计约束 |
|---|---|---|
| 必须 | relay 主机或管理员登录被攻陷，攻击者取得所配置远端用户的权限 | 专用 SSH 密钥，按主机或信任域拆分；最小 Unix 权限；限制 relay 出站目标和远端 SSH 入站来源；明确这是集中访问入口 [S1] |
| 必须 | 不验证 SSH 主机公钥，中间人可冒充远端 | 独立 known_hosts，未知与变更都拒绝；带外核对指纹后才能更新；禁止 InsecureIgnoreHostKey [S1][S3][S4] |
| 必须 | 将密钥放入默认可下载的家目录，文件 API 可读到凭据 | 管理凭据路径与文件根目录隔离；所有文件操作保护凭据及其祖先目录；防止符号链接绕过。0600 不能隔离同一个服务用户 |
| 必须 | 允许浏览器传任意 SSH 地址，将 relay 变成内网探测或横向跳转入口 | 只接受配置中的 host ID；禁用网页新增任意目的地；DNS 校验和实际拨号使用同一份已批准 IP [S6] |
| 必须 | SSH 远端命令通常仍由 shell 解释，复用本机 argv 写法后拼字符串会引入注入 | 固定操作模板；逐参数 POSIX 引用；只接受后端生成的 session ID；禁止浏览器提交 raw command [S3] |
| 必须 | 恶意网站借 Cookie 建立终端 WS，或到期 Cookie 的 WS 长期存活 | 完整 Origin 白名单、WS 握手认证、活动连接到期关闭、注销撤销；写 API 校验 Origin/CSRF [S5] |
| 必须 | 同名会话互相替换、切换主机后快捷命令发到旧连接 | 复合会话键；前端连接代次；切换时关闭旧终端并禁用输入；界面常驻主机名 |
| 必须 | 网络半开、恶意远端或慢客户端导致挂起和无界内存 | 拨号/握手/操作各有超时；SSH 与 WS 独立存活检测；消息、连接数和输出上限 [S3][S5] |
| 应做 | SSH agent 转发给远端，远端可以借用 agent 的签名能力 | 默认不接入个人 agent，也不启用 agent/X11/任意端口转发；跳板路径另做显式路由 [S1] |
| 应做 | 终端输出触发不可信链接、HTML 或自动剪贴板写入 | 终端字节只交 xterm；名称与错误作为文本渲染；禁止远端自动执行网页脚本或无交互写剪贴板 |
| 应做 | 所有主机共用一个密钥，或日志记录口令、终端输入和输出 | 可独立撤销的密钥引用；只记录连接元数据、结果、流量和时长；日志权限与轮换受控 |

### 凭据保护的实际限度

建议使用应用专用、目录 0700/文件 0600 的凭据目录；可以部署在服务用户家目录之外，但路径本身不能构成隔离。启动时以 `Lstat` 检查私钥是当前服务 UID 拥有的普通文件、不是符号链接且没有 group/other 权限；父目录不可由其他用户写入。`known_hosts` 也必须是可信用户拥有且不可被非服务用户写入的普通文件。加载与连接使用同一份已验证内容，配置重载/重启时重新校验，避免权限宽松或路径替换悄悄启用 relay。文件 API 需要对受保护路径、解析后的真实路径，以及会覆盖/删除其父目录的操作统一拒绝；保护范围也包括含凭据的应用配置与认证材料，不只某个文件后缀。

**本机可交互终端仍可读取同用户可读的密钥，或利用 SSH 连接能力。**因此，上述文件 API 拒绝规则减少误操作和独立文件接口的暴露面，不构成对本机终端管理员的保密保证。在当前个人使用模型下接受这一权限等价关系；若不能接受，需将本机终端运行身份与 relay 凭据持有者隔离，使用独立服务/部署，而不是继续堆文件路径黑名单。

### 主机密钥与用户密钥不能混淆

- **主机密钥**证明“连接的是哪台服务器”，保存在 known_hosts。
- **用户密钥**证明“relay 有权以哪个远端用户登录”，私钥只留在 relay。
- 首次录入主机密钥时，从远端控制台或可信管理通道核对 SHA256 指纹。`ssh-keyscan` 只能收集公钥，不能证明来源可信 [S4]。
- 非标准端口按 known_hosts 的 `[host]:port` 规则处理。变更时停止连接并提示管理员核实，不自动删除旧记录或接受新 key。
- 第一版只支持应用专用私钥文件。若使用加密私钥，口令从部署秘密文件/凭据注入读取，不写入 YAML、命令行、浏览器或日志；解析和解密失败应明确报错。
- 密钥轮换或撤销需关闭已有 SSH 连接并重启/重新加载服务。只改 authorized_keys 通常不能终止已认证连接。

### 远端用户与授权

优先以已拥有目标 tmux 会话的普通用户连接，不默认使用 root。可在远端专用 authorized_keys 条目上限制来源、关闭 agent/X11/端口转发，但必须允许 PTY；不要直接使用禁止 PTY 的限制组合。保留远端管理员原有的其他 key 条目。

即使设置 forced-command 仅允许 tmux，tmux 内的 shell 和 run-shell 等能力仍可能执行用户命令。此功能不宣称提供“只能操作 tmux、不能执行系统命令”的隔离。

## 6. 配置与主机准入

示例仅展示拟议新增字段，实际实现需要加入配置结构、严格 YAML 校验、文档和测试：

```yaml
relay:
  enabled: true
  allowed_origins: ["https://terminal.example.com"]
  known_hosts_file: "/etc/webtmux/ssh/known_hosts"
  connect_timeout_sec: 10
  command_timeout_sec: 5
  keepalive_interval_sec: 15
  keepalive_failures: 3
  max_connections: 16
  max_connections_per_host: 4
  credentials:
    - id: "dev-a-key"
      private_key_file: "/etc/webtmux/ssh/dev-a_ed25519"
  hosts:
    - id: "dev-a"
      name: "开发机 A"
      address: "10.20.0.11"
      port: 22
      user: "alice"
      credential_id: "dev-a-key"
      allowed_ips: ["10.20.0.11/32"]
      tmux_binary: "/usr/bin/tmux"
      tmux_socket: ""
```

准入规则：

1. 保留固定 `local` 主机，对应现有 TmuxSocket；`local` 为保留 ID。无 relay 配置时运行现有本机模式。
2. 主机/凭据 ID 唯一，允许固定的 ASCII ID 字符集；端口和超时合法；凭据引用存在；tmux_binary 为管理员配置的绝对路径，不支持 shell 片段。
3. tmux_socket 沿用当前 `tmux -L` 的 socket 名语义，不将其误当 `-S` 绝对路径。每个 Host 对应固定远端用户和一个 socket 命名空间。
4. `allowed_ips` 为必填、显式的实际目的地址范围，校验 IPv4/IPv6 及规范化后的 IPv4 映射地址。DNS 所有候选地址都需通过准入；直接拨到已校验 IP，主机密钥仍按配置的逻辑 host:port 校验，不能再次偷偷解析 DNS。
5. 允许明确配置的私网目标；阻止未获批准的回环、链路本地、云元数据等地址。不能为了防 SSRF 一刀切禁止所有私网，因为访问内网机器就是本功能的目的。
6. 配置结构、可信主机文件或本地凭据无效时启动失败；远端断网、认证拒绝等运行期错误只影响对应主机。启动不要求每台远端在线。
7. relay 启用时拒绝 `AllowAllOrigins`。Origin 比较完整 scheme/host/port，无 Origin 的浏览器终端连接拒绝；反向代理按已有可信代理配置确定 HTTPS，不能直接信任客户端转发头。
8. 浏览器侧必须使用 HTTPS/WSS。同机 Nginx 到回环 HTTP 可沿用现有部署；跨机器代理上游使用受保护传输。仅打开 SSH 加密不能保护浏览器到 relay 这一段。

生产入口建议结合 TOTP、受信客户端证书或合适的强认证策略。当前 WebAuthn 可以替代密码登录；“注册过 Passkey”不等于所有登录路径都要求第二因素，弱密码入口仍需单独处理。

## 7. API、终端协议与兼容性

所有新接口默认需要认证；base_path 继续由现有中间件统一处理。`/api/config` 不返回主机地址、用户、凭据路径或可信 key，也不主动探测远端。

| 接口（相对 base_path） | 行为 |
|---|---|
| `GET /api/hosts` | 返回 ID、名称、类型、能力；列表读取不逐台 SSH 扫描 |
| `GET /api/hosts/{hostID}/sessions` | 查询单台主机；各主机独立返回成功/失败 |
| `POST /api/hosts/{hostID}/sessions/create` | `{ "name": "work" }` → 新 Session |
| `POST /api/hosts/{hostID}/sessions/kill` | `{ "session_id": "$3" }` → 删除精确目标 |
| `GET /api/hosts/{hostID}/tmux-options` | 返回白名单只读选项；选主机时刷新 mode-keys |
| `/ws?host=dev-a&session_id=%243` | 新客户端协商 `webtmux.v2` 子协议，连接指定目标 |

响应示例：

```json
{"hosts":[{"id":"local","name":"本机","type":"local","capabilities":["tmux","files","system"]},{"id":"dev-a","name":"开发机 A","type":"ssh","capabilities":["tmux"]}]}
```

```json
{"host_id":"dev-a","sessions":[{"id":"$3","name":"work","attached":1,"windows":2}]}
```

```json
{"error":{"code":"SSH_HOST_KEY_CHANGED","message":"远端主机密钥与可信记录不符，请核实后更新。","retryable":false}}
```

错误映射：未知主机/会话 404；参数非法 400；未登录/到期 401；容量满 429；连接超时 504；认证、主机 key 和远端协议失败 502；确认 tmux 不可用 503。错误响应不暴露原始 key、私钥路径或不受控 stderr。`[]` 只能表示成功确认没有会话；SSH 失败、tmux 缺失、socket 不可达不能伪装为空列表。无 tmux server 的初始状态仍允许显式尝试 Create，失败继续明确返回。

### WebSocket v2

- HTTP 握手成功只代表 WS 已建立。v2 使用文本 JSON 控制帧，二进制帧专门传终端字节；不将控制消息画进终端。
- 浏览器输入为二进制；resize 为 `{ "type":"resize", "cols":120, "rows":40 }`。字符尺寸范围为列 2–1000、行 1–1000；SSH `WindowChange` 参数是 rows、cols，适配层负责顺序转换。
- 服务端控制事件包括 `connecting`、`ready`、`error`；error 带稳定 code 与 retryable。ready 不以 TCP/WS 建连为依据；远端 PTY、exec 请求成功后仍需结合首批终端输出判断已连通，后续退出立即更新状态。
- Go `Session.Start` 被远端接受不等于 tmux 一直存活；首帧和随后退出都必须处理，不能显示永久的绿色假连接。
- 认证失败、主机 key 异常、会话不存在与正常被替换不自动重试；临时网络问题执行有限退避。升级前失败由认证后的对应 REST 请求取得错误详情，不能假定浏览器可直接读到 WS 握手的 HTTP body。
- 不在 URL、子协议或日志中放 SSH 密码、私钥、登录 Cookie 副本等认证材料。

### 旧客户端兼容

原 `/api/sessions`、create、kill 和 `/ws?session=name` 继续只表示本机，保持原 JSON 形状及 tmux 不可达时的 503 + warning 行为。不传 host 时不能自动改为当前远端。

新增客户端统一走按主机接口与 v2。旧客户端不协商 v2，继续旧字节协议；服务器按协商结果编码，不能给旧页面发送新控制 JSON。旧 name 入口在服务端解析为精确 tmux ID 后，再进入统一连接管理，从而与新本机入口共享排他规则。兼容入口长期只作薄适配，连接与清理逻辑只有一份。

## 8. SSH 与连接生命周期

### 建立连接

1. 校验登录、Origin、host ID、session ID、请求大小，预占全局及主机连接额度。
2. 从只读注册表取配置，解析并校验目的 IP；10 秒预算覆盖拨号和 SSH 握手。设置底层连接握手 deadline；取消或超时主动关闭连接，不能仅依赖 ClientConfig.Timeout。
3. 先验证主机 key，再使用对应用户密钥认证。禁止自动降级密码、交互式口令提示、弱算法或不校验主机 key。
4. 一次性操作开无 PTY SSH session；Attach 请求远端 PTY，初始 TERM 为 xterm-256color，传入初始行列数并执行固定的 attach 命令。
5. 并发排空 stderr，防止 SSH 有限缓冲堵塞。服务端诊断输出有上限且脱敏；终端输出本身不得作为 HTML。
6. 将远端 stdin/stdout 与 WS 对接，独立运行 SSH keepalive 和 WS ping/pong。

远端命令适配面向已验证的 Linux/Unix 与 POSIX 兼容登录 shell。`ssh.Session.Run/Start(string)` 传的是命令字符串，远端通常经过 shell 解释 [S3]。固定模板应处理 TMUX/TMUX_PANE 环境污染、引用绝对程序路径和每个参数；不拼接 `cd <用户输入> && ...`，不执行用户提交的命令模板。Attach 不使用 `-d` 强制踢掉用户的其他原生 tmux 客户端。

新建会话名限制为 1–64 字符的保守集合，例如 `[A-Za-z0-9_][A-Za-z0-9_-]{0,63}`。已有会话按服务端列出的 `$N` ID 精确选择，显示名称不作为 shell 参数。列表格式必须可逆解析名称，不能继续依赖任意名称都不含 `|` 的假设；遇到歧义项明确报错，不能猜目标。

### 超时、容量与故障隔离

- 第一版不做跨操作 SSH 连接池：每个 attach 独立一个 SSH transport，每个一次性操作独立连接。减少共享故障与 SSH MaxSessions 干扰；握手开销可在实际测量后再优化。
- 全局默认最多 16 个、单主机 4 个并发 SSH transport，包含控制命令、正在握手和终端连接；额度在失败/取消时释放。单主机持续失败采用短暂冷却，不能后台无休止探测。
- 握手成功后一次性命令预算 5 秒；超时/取消关闭它专属的 transport，使阻塞的请求退出。Attach 不用这个短超时，而随终端生命周期存活。
- SSH 存活检查初始建议 15 秒、连续 3 次失败断开；请求本身必须有有界等待，超时关闭 transport 解阻塞，不能每次超时泄漏一个 goroutine。任何协议不兼容需在联调中明确识别，不能误判远端永远在线。
- WS 沿用现有 30 秒 ping、60 秒 pong 超时与慢客户端关闭机制。WS 和 SSH 健康是两件事；浏览器在线不代表远端在线。
- WS 单条消息最多 64 KiB，前端大粘贴分块；握手期间禁用输入，只保留最后一次 resize。一次性命令 stdout 上限 1 MiB，stderr 上限 16 KiB；终端流不积攒无限历史。此数值是初始建议，需用移动端和高输出 TUI 验证。
- 主机列表不聚合等待所有远端；页面只查询选中主机。状态包含最近检查时间与明确失败原因，不能把“TCP 可达”标成“tmux 健康”。

### 替换、关闭与恢复

1. 同一个 SessionKey 的连接建立/替换需逐键串行；全局锁只用于短暂查表，关闭/等待/SSH 网络 I/O 不持全局锁。
2. 新连接先撤销旧连接的输入资格，再有界关闭旧终端；最终发布新连接前再次核对连接代次。旧 handler 的 defer 不得删除新连接记录。
3. 替换仅关闭本应用拥有的 SSH session/transport 或本机 attach 子进程；不能远端 `pkill tmux`、调用 kill-session 或清理别人的 attach。本机 orphan 机制仍只留在本机后端。
4. Close 幂等，退出时关闭 WS、SSH channel/transport，结束 keepalive 和泵，等待自身 goroutine 回收；Done 表示回收完成，不要求远端有本机 PID。
5. 临时网络断开后重新建 SSH 并 attach，tmux 重绘当前屏幕；不重放上一连接尚未确认的输入，不自动创建同名替代会话。Create/Kill 的网络超时不能盲目重试，先查询状态。
6. 前端自动重试使用 1/2/4/8/16/30 秒退避并加抖动，最多 8 次；自动重连和 WS onopen 不重置次数，真正收到健康终端数据后重置。主动切主机可重置。
7. 登录有效期检查延伸到活动连接。以握手时已验证 token 的到期时间为上限；WS ping 和终端流量不续认证。HTTP 续签后可在重连时使用新 Cookie。logout 增加服务端登录代次/撤销状态，使旧 Cookie 不能重新打开 relay；注销当前单一管理员时关闭其全部连接。

应用不会主动删除远端 tmux 会话，但不能保证“断线后任务绝对存活”：远端 `destroy-unattached`、`exit-unattached`、主机重启、服务管理器的登录清理策略都可能改变行为 [S2]。初次接入应检查这些设置；不擅自修改用户已有 tmux 配置。

## 9. 界面、文件与观测

- 主机选择器在会话列表之前；终端标题固定显示“主机 / 会话”，删除确认与快捷命令执行目标同样显示主机。
- 前端分别保存“选中主机”和“当前已连接目标”。切换先禁用输入、清掉旧回调和重连定时器，再建新连接；旧事件按代次丢弃。
- 远端 SSH 失败显示“连接超时 / 认证失败 / 主机密钥不符 / tmux 不可用”等具体状态。失败时不退回本机，不展示伪造的空会话列表。
- 远端模式隐藏或禁用文件管理和系统监控，并说明第一版未提供这两项远端能力；不能让用户误以为正在操作远端，实际却改了 relay 的文件。
- 现有文件和监控 API 保持明确的本机资源语义。如果给接口增加 host 参数，远端请求必须返回 `CAPABILITY_UNSUPPORTED`，不能忽略参数后继续访问本机。
- mode-keys 随主机刷新，不能沿用另一台机器的 vi/emacs 设置。
- 记录 host ID、session ID、源客户端 IP、连接 ID、错误码、耗时、字节数和重连次数；避免记录终端按键、命令全文、输出、密码和私钥。现有 Activity 增加 host_id，作为用户最近操作展示，不能把仅保留 100 条的活动列表宣传成完整安全审计。
- 登录、主机配置变更、可信 key 更新与凭据轮换留管理员操作记录。指标和日志标签避免使用高基数的任意会话名。

## 10. 实施顺序与验收

这些是实现建议，尚未开始执行；不需要为了评审设计连接真实主机。

| 步骤 | 内容 | 独立退出条件 |
|---|---|---|
| P1 | 从庞大的 server.go 局部抽出终端连接编排，保持原有本机行为 | 现有相关测试通过，旧 API 与 WS 协议不变 |
| P2 | 引入 Host、SessionKey、Backend 和本机适配，补配置准入、凭据路径保护与认证边界 | 无远端主机也能运行；本机旧/新入口共享排他行为；安全准入失败可观察 |
| P3 | 实现 SSH 严格验证、固定命令、PTY、缩放、超时和回收 | 隔离 SSH 测试服务覆盖正确/错误 key、无响应、认证拒绝、命令输出上限 |
| P4 | 接入按主机 API、v2 WS、逐键连接替换与故障隔离 | 两台模拟主机同名会话互不干扰；一台阻塞不阻塞其他目标 |
| P5 | 接入主机选择、连接代次、有限重试和插件能力显示 | 浏览器验证切换、重连、复制模式、移动端 resize，输入不会串机 |
| P6 | 专用测试账号联调、文档和回退演练 | SSH/tmux 版本、断网及任务存活条件有实际证据；原有本机回归通过 |

结构调整仅限本功能相关的终端编排和后端归属，不同时重写整页前端、登录系统或整个 server 目录。服务端和前端文件都已较大，需要局部拆分以避免把 SSH 生命周期继续塞进既有巨型函数。

验收场景：

| ID | 场景 | 必须观察到的结果 | 负责步骤 |
|---|---|---|---|
| C01 | relay 未配置/关闭，旧页面与旧 API | 本机访问、base_path、错误形状保持兼容 | P1、P2、P4 |
| C02 | 本机与两台远端存在同名 work | 分别列出/连接；仅同一主机同一 session ID 互相替换 | P2、P4、P5 |
| C03 | 未知主机、未知 key、变更 key、凭据失败 | 明确拒绝，无接受任意 key 的回退 | P2、P3 |
| C04 | 任意地址请求、DNS 改到未批准 IP、IPv6/映射地址 | 未准入目的地不建立 TCP 连接，不产生第二次未校验解析 | P2、P3 |
| C05 | 参数带引号、分号、换行、美元符号，已有特殊显示名 | 非法参数拒绝或作为纯数据处理，目标精确，不执行额外命令 | P3 |
| C06 | 多主机并发替换、握手中取消、慢 SSH/半开连接 | 无串机、无永久锁、无无限 goroutine/进程/连接累积 | P3、P4 |
| C07 | SSH 中断、浏览器断网、慢客户端、高输出 TUI | 及时断开、有限重连、屏幕恢复、不重放输入、不主动杀 tmux | P3、P4、P5、P6 |
| C08 | 自动重连连续失败但 WS 能握手 | 重试达到上限停止，不被 connect/onopen 清零 | P5 |
| C09 | 外站 Origin、无 Origin、未登录、过期、logout 后旧 Cookie | 终端拒绝或关闭，旧 Cookie 不能恢复连接；写 API 不接受跨站操作 | P2、P4 |
| C10 | 直接下载 key、symlink 到 key、覆盖/删除凭据祖先目录 | 所有文件接口统一拒绝；文档明确本机终端管理员仍有同用户权限 | P2 |
| C11 | 远端视图打开文件/监控、旧连接迟到事件、快捷命令 | 不访问本机冒充远端，不对旧目标写入，host 标签始终可见 | P5 |
| C12 | 大粘贴、巨大单帧、无界命令输出、取消操作 | 合法输入按块到达，超限关闭/拒绝，资源额度归还 | P3、P4、P5 |
| C13 | 远端无 tmux/无 server、会话已删、Create 返回前断网 | 空列表与故障分开；不自动创建或重复创建；错误可诊断 | P3、P4、P6 |
| C14 | 登出、正常关闭、关闭 relay 与密钥轮换 | 连接被回收，用户 tmux 会话按远端策略保留，旧认证失效 | P2、P3、P4、P6 |

测试使用临时 SSH host/user key、隔离 sshd 与独立 tmux socket；任何创建/删除测试不得触碰个人已有会话。运行相关 Go 测试、完整 `go test ./...`、可用平台上的 race 检查及 `govulncheck`；对移动端交互做浏览器验证。仓库已有 arm64 race 环境限制记录，应在受支持环境运行并保留证据，不将跳过视为通过。

设计阶段仅做静态代码核对和公开资料调研；后续实现阶段的测试、依赖修复与隔离 OpenSSH 联调记录见 `ssh-relay-implementation.md`。真实业务主机与现网服务未变更。

## 11. 上线与关闭

先部署仅含本机适配的版本并验证兼容，再用一台低风险 SSH 主机试点；验证主机 key、权限、断网和回收后逐台增加配置。

关闭 relay 时拒绝新的远端连接并回收已有远端连接，移除/关闭 hosts 配置后重启；保留本机模式。需要完全撤销访问时，移除远端 authorized_keys 对应专用公钥并终止已有 SSH 连接；删除 relay 上不再需要的私钥。关闭网页功能本身不等于撤销其他地方持有的 SSH key。

第一版通过重启应用应用配置变化，不增加热加载、动态主机编辑或连接池；重启会断开浏览器/SSH attach，远端任务是否保留仍受第 8 节条件约束。

## 12. 网络拓扑的待确认项

| 实际条件 | 设计调整 |
|---|---|
| webtmux 能直连每台主机的 SSH | 采用本草案，配置 host 和专用凭据即可 |
| 只能经跳板机到远端 | 增加显式跳板路由，逐跳验证 key 和独立凭据；Go SSH 不自动读取 ProxyJump。可通过已验证的跳板 SSH direct-tcpip 通道建立内层 SSH，需要跳板批准相应转发；或重新评估 OpenSSH 客户端方案 |
| 远端只能主动向外连接 | 直连 SSH relay 不能解决可达性；先考虑受控 VPN/已维护隧道，仍不满足时再设计反向 agent，补注册、身份、升级、吊销和目标绑定 |

需要用户审阅的是网络拓扑、单一可信管理员这一权限模型，以及是否接受第一版文件/监控仅支持本机。其余内容作为可评审的实现建议，不表示已经批准上线。

## 13. 调研来源

2026-12-04 使用 **as-search** 的 HTTP 结构化搜索定位资料，并核对可取得的官方原文。未使用 LLM 搜索结果作为事实依据。搜索摘要存在混合不同配置项的情况，例如 ServerAliveInterval 与 ServerAliveCountMax；本稿以对应原文和代码行为为准。OWASP 页面直接抓取未成功，相应条目使用搜索返回的原页面摘录，不声称核对了全文。

- **[S1] OpenSSH ssh_config**：ForwardAgent、StrictHostKeyChecking、ServerAliveInterval/CountMax、ProxyJump 的含义与限制。<https://man.openbsd.org/ssh_config>
- **[S2] tmux 手册**：会话目标、attach、destroy-unattached、exit-unattached。搜索命中历史版本，具体选项支持须以落地主机的版本复核。<https://man.openbsd.org/OpenBSD-6.5/tmux.1>
- **[S3] Go SSH 文档，固定现有依赖 v0.52.0**：HostKeyCallback、InsecureIgnoreHostKey、Session.Start/Run、RequestPty、WindowChange、stderr 缓冲。<https://pkg.go.dev/golang.org/x/crypto@v0.52.0/ssh>
- **[S4] OpenSSH ssh-keyscan**：未经验证的扫描结果仍会遭受中间人攻击。<https://man.openbsd.org/ssh-keyscan>
- **[S5] OWASP WebSocket Security Cheat Sheet**：Origin 白名单、认证生命周期、消息大小和资源限制。其一般消息频率示例不能照搬到逐键终端输入，终端需要按字节量、并发量和真实交互验证限额。<https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html>
- **[S6] OWASP SSRF Prevention Cheat Sheet**：目的地白名单、DNS 重绑定、解析与实际连接地址一致。将此目的地准入原则应用到 SSH 拨号，不将其误述为 SSH 专用规范。<https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html>

架构图交付为 Mermaid 源码，已核对节点/连线与正文语义；当前环境未提供 Mermaid 渲染器，未完成图形渲染验收。
