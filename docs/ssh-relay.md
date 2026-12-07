# SSH relay 使用指南

webtmux 作为统一入口，通过 SSH 访问管理员预先配置的远端 tmux。浏览器不持有 SSH 凭据，远端无需部署 webtmux。当前支持直连 SSH、主机会话查询/创建/连接/删除、PTY 缩放、快捷键与有限断线重连。

## 1. 前置条件

- webtmux 所在机器能连接远端 SSH 地址与端口。远端登录 shell 需兼容 POSIX 命令语法，已安装 tmux。
- 使用有权访问目标 tmux socket 的远端 Unix 用户。一般应使用该会话的所有者；换成其他普通用户通常看不到原来的会话。
- 浏览器通过 HTTPS/WSS 访问入口。同机 Nginx 可以代理到回环 HTTP，但必须配置其 `trusted_proxy_cidrs` 并正确覆盖 `X-Forwarded-Proto`，参见 [安全传输配置](transport-security.md)。
- 本功能按单一可信管理员设计。能交互 tmux 通常就能以远端用户身份执行任意命令；本机终端管理员也能读取服务用户有权读取的密钥。文件 API 的保护不构成对这个管理员的隔离。

当前不读取 `~/.ssh/config`、不支持 ProxyJump/ProxyCommand、agent 转发、交互式 SSH 密码或网页动态添加主机。仅支持本机文件管理与系统监控，切到远端时页面会隐藏这两项入口。

## 2. 准备专用凭据

为该应用准备专用 SSH 用户密钥，将公钥添加到目标用户的 `authorized_keys`。建议每台主机或信任域独立使用密钥，避免使用个人通用私钥。私钥只部署在 relay 主机。

凭据目录建议 `0700`，私钥必须为 webtmux **服务运行用户拥有的普通文件**，权限不能向 group/other 开放，通常为 `0600`。父目录不能被其他用户写入，不能通过符号链接加载凭据。known_hosts 可以由服务用户或 root 拥有，但不能被 group/other 写入。启动时会检查权限、所有者与格式，错误时停止启动。

远端 key 条目可以限制 relay 的来源地址，并关闭 agent/X11/端口转发；必须保留 PTY 权限。不要覆盖现有 key 条目或使用 `no-pty`。即使 forced-command 只允许运行 tmux，也不能将 tmux 内的 shell 当作安全沙箱。

如私钥有口令，使用内置 Vault 保存加密口令；不要再配置明文 `passphrase_file`。首次启动前为 Vault 准备专用目录，必须已经存在、由服务用户拥有且权限为 `0700`，例如 `/var/lib/webtmux/vault/`。应用登录后打开页面顶部的 Vault，设置不少于 12 个字符的主密码，之后将 SSH 口令存入对应凭据。主密码不会持久化；服务重启、管理员登出或手动锁定后需要重新输入。密码 KDF 使用 age scrypt（工作因子 18），创建/解锁/改密需要一到数秒。

## 3. 建立可信主机记录

从远端控制台或其他可信管理通道读取并核对 SSH 主机公钥的 SHA256 指纹，再将该公钥写入专用 known_hosts。`ssh-keyscan` 可收集公钥，但扫描本身不能验证来源，不能把扫描结果直接当作已信任。

普通端口记录形式：

```text
server.example.com ssh-ed25519 BASE64_PUBLIC_HOST_KEY
```

非标准端口形式：

```text
[server.example.com]:2222 ssh-ed25519 BASE64_PUBLIC_HOST_KEY
```

记录中的主机名应与配置的 `address` 一致。所有未知或变更的 key 都拒绝连接；界面不会提供“忽略验证”。更新 key 前应带外核对，更新文件后重启服务。不要通过删除旧记录、关闭校验来消除错误。

## 4. 配置主机

在现有配置中加入以下内容；这是以同机 Nginx 提供 HTTPS 为例的增量：

```yaml
trusted_proxy_cidrs: ["127.0.0.1/32"]
relay:
  enabled: true
  allowed_origins: ["https://terminal.example.com"]
  known_hosts_file: "/etc/webtmux/ssh/known_hosts"
  vault_file: "/var/lib/webtmux/vault/credentials.age"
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

- `allowed_origins` 是准确的浏览器 HTTPS origin，包含非标准端口，不含 `/tmux` 等路径、末尾 `/`、通配符或用户信息。relay 启用时不接受 `allow_all_origins`；无 Origin 的终端握手也拒绝。
- `hosts[].id` 是稳定 ID，允许字母、数字、下划线和连字符，不得重复，`local` 为保留值。浏览器仅传 ID，不能选择任意目标地址。
- `allowed_ips` 必填，采用 IPv4/IPv6 CIDR。使用域名时，全部解析地址均须获准；实际拨号只使用已批准地址，SSH 主机 key 仍按 `address:port` 检查。DNS 变化需要先更新范围，不能配置过宽的网段以省事。
- `tmux_binary` 是远端 tmux 的绝对路径，默认 `/usr/bin/tmux`；远端版本和已有 tmux server 必须兼容。
- `tmux_socket` 是 `tmux -L` 的名称，不是 `-S` 的绝对路径。空值使用目标用户的默认 tmux server。
- 默认拨号加握手预算 10 秒，单次命令预算 5 秒；全局最多 16 个、每主机 4 个 SSH transport，包含控制命令和终端。无跨操作连接池。
- SSH keepalive 每 15 秒检查，等待预算为 3 个间隔；浏览器 WS 与 SSH 独立检测半开连接。大粘贴自动分块，单帧限制 64 KiB。

`relay` 当前只通过 YAML 配置，不增加整套环境变量或 CLI 主机参数。修改后重启服务生效。远端主机不在线不会阻止本机模式启动，但本地凭据/配置无效会停止启动。

配置 `vault_file` 后，应用启动时 Vault 默认锁定。锁定时远端 SSH 会返回明确的 Vault 锁定状态，本机终端仍正常。Vault 页面可创建/解锁、锁定、更新或移除 SSH 口令、修改主密码并下载 age 加密备份；口令更新/移除会关闭旧 SSH 连接。备份只包含 age 密文，解密还需要主密码，重装/迁移时仍需部署原私钥。忘记主密码无法恢复。备份不要提交到代码仓库。

从旧 `passphrase_file` 配置迁移：先确认要使用的私钥口令，在服务端准备专用 `0700` Vault 目录；删除对应 YAML 字段并添加 `vault_file`，重启服务后通过浏览器创建 Vault 并录入口令。迁移前由管理员自行备份原明文文件；确认 Vault 备份恢复后，再通过安全方式销毁旧明文文件。新版本会拒绝旧字段，不会自动读取或删除它，也不会覆盖现有密文 Vault。

## 5. 使用与错误处理

登录后打开右上角折叠菜单选择主机，再打开“会话”。底部状态栏显示当前主机和会话，记录及会话卡片通过浮层角标区分本机与远端，删除确认、快捷命令目标同样带有主机信息。菜单覆盖内容，不占用额外工具行；点击外部或按 Escape 关闭。Vault 也从此菜单打开。不同主机的同名会话互不替换；同一目标的新浏览器终端会替换本应用的旧连接，不会踢掉用户原生 tmux 客户端。

| 提示 | 处理方法 |
|---|---|
| 主机尚未加入可信记录 / 主机密钥不符 | 核对地址、端口、远端 key；验证后更新 known_hosts 并重启 |
| SSH 认证失败 | 检查远端用户名、公钥授权及服务用户的专用私钥 |
| 地址不在批准的 IP 范围 | 检查 DNS 与 allowed_ips，不要绕过准入 |
| tmux 操作失败 / 不可用 | 核对 tmux 路径、版本、socket 与目标用户；无 server 时仍可显式创建新会话 |
| 连接数已达上限 | 关闭不用的终端，稍后重试 |
| 会话已不存在 | 刷新列表；不会自动创建或连接同名新会话 |
| 登录已过期 | 重新登录；WS 不因 ping 或终端流量而无限续期 |

正常无会话与后端失败是不同状态；后端错误不会伪装成空列表，也不会自动回退到本机。创建/删除请求超时可能已在远端生效，先刷新列表，不要盲目重复。

应用关闭 SSH attach 时不会调用 kill-session；实际任务能否在断线后保留仍受远端 `destroy-unattached`、`exit-unattached`、登录清理策略和主机重启影响。接入前检查这些条件，应用不擅自修改远端配置。

自动重连采用有限退避，最多 8 次；认证、主机 key、会话不存在等错误需人工处理。重连只重新 attach 和恢复屏幕，不重放旧连接的输入。

## 6. 保护和撤销

relay 启用后，文件管理接口拒绝访问已配置的私钥、口令、known_hosts、应用 YAML、其同目录的 `env`/`.env`、WebAuthn 数据目录与 TLS 私钥；删除这些文件的父目录同样拒绝。这里针对文件接口控制暴露面，不能隔离本机终端的同用户权限。

退出登录会关闭当前管理员的终端连接，并使旧 Cookie 失效。设置 `relay.enabled: false` 并重启可关闭远端入口、保留本机使用。完全撤销 SSH 授权还需移除远端专用公钥，并终止已有 SSH 连接；仅修改 authorized_keys 不会终止已认证连接。

右上角菜单的“连接日志”可在手机或桌面查看当前连接，以及建立、就绪、断开和失败事件，显示主机、会话、原因、时长与流量。支持按主机筛选和手动刷新；弹窗可见时每 5 秒刷新，关闭或切到后台后停止。最近事件在内存中最多保留 200 条，服务重启清空；重复后台失败会合并计数。仅记录连接元数据，不记录终端输入输出、口令、私钥、SSH 地址或原始错误。Activity 是最近操作列表，不能作为完整堡垒机审计。
