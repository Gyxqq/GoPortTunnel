# GoPortTunnel 发布包使用说明

本发布包对应**一种操作系统与架构**（文件名包含操作系统与 GOARCH，默认 `amd64`），同时包含服务端和客户端：

- Linux 包：`tunnel-server`、`tunnel-client`
- Windows 包：`tunnel-server.exe`、`tunnel-client.exe`

如果你在 Linux 上运行服务端、Windows 电脑上运行玩家客户端，需要分别下载 Linux 包和 Windows 包：

| 下载/使用的包 | 部署位置 | 使用其中的程序 |
|---|---|---|
| `goporttunnel-linux-amd64.tar.gz` | 服务端 Linux 主机 | `tunnel-server`（也可在同一系统跑客户端） |
| `goporttunnel-windows-amd64.zip` | 玩家 Windows 电脑 | `tunnel-client.exe` |

---

## 1. 包内文件

| 路径 | 用途 |
|---|---|
| `tunnel-server` / `tunnel-server.exe` | 服务端程序：监听 UDP/QUIC 地址与可选 TCP/TLS 地址（`listen` / `listen_tcp`，均支持多地址与 IPv6），连接服务端本机 `127.0.0.1:<目标端口>` |
| `tunnel-client` / `tunnel-client.exe` | 客户端程序：连接服务端，把本地监听端口映射到服务端白名单端口 |
| `README.md` | 本说明 |
| `examples/server.toml.example` | 通用服务端配置模板（可映射 TCP/UDP，按需修改） |
| `examples/client.toml.example` | 通用客户端配置模板 |
| `dst-config/README.md` | 饥荒（Don't Starve Together）双 shard 部署专用说明 |
| `dst-config/server.toml.example` | 饥荒专用服务端模板：UDP `10999`、`10998` |
| `dst-config/client.toml.example` | 饥荒专用客户端模板：同时映射 `10999` 与 `10998` |

所有 `.example` 都是**带尖括号占位符的模板，不能直接启动**。真实 `server.toml`、`client.toml`、`server-cert.pem`、`server-key.pem` 属于部署机密，不要提交到 Git 或发给无关人员。

---

## 2. 先分清四个安全材料

`tunnel-server init` 会生成共享密钥、证书、私钥，并打印指纹。它们的分工如下：

| 字段/文件 | 是否秘密 | 存放位置 | 作用 |
|---|---|---|---|
| `server.toml` 里的 `key` | **是** | 服务端 `server.toml` + 每个玩家 `client.toml` | 客户端认证：证明客户端有权使用隧道；服务端与所有客户端必须一致 |
| `client.toml` 里的 `server_pin` | 否，公开指纹 | 每个玩家 `client.toml` | 服务端身份校验：SHA-256 证书公钥指纹，防止连到假服务端/中间人 |
| `server-cert.pem` | 公开证书 | 仅服务端，与 `server.toml` 同目录 | 自签名 TLS 1.3 证书，客户端用 `server_pin` 校验它 |
| `server-key.pem` | **是，私钥** | 仅服务端，与 `server.toml` 同目录 | TLS 握手签名用的私钥，绝不发给客户端 |

- `server_pin` 是 `tunnel-server init` 输出的一行 `server_pin = "..."`，由管理员通过可信渠道复制给玩家。
- `key` 从服务端 `server.toml` 中复制给玩家；不要写进公开聊天、日志或仓库。
- 客户端必须先校验 `server_pin`，通过后才会发送 `key`。

---

## 3. 快速开始

### 3.1 服务端初始化（只做一次）

Linux：

```bash
mkdir -p /opt/goporttunnel
cd /opt/goporttunnel
# 把 tunnel-server 放到该目录，然后：
chmod +x tunnel-server
./tunnel-server init
```

Windows：

```powershell
# 把 tunnel-server.exe 放到部署目录（例如 C:\GoPortTunnel），在该目录执行：
.\tunnel-server.exe init
```

`init` 在**可执行文件所在目录**（或 `init -c <配置路径>` 指定目录）生成：

- `server.toml`：已写入随机 32 字节共享密钥的标准 Base64
- `server-cert.pem`：自签名服务端证书
- `server-key.pem`：服务端私钥（Unix `0600`）

并打印：

```text
server_pin = "64位十六进制指纹"
```

请记录 `server_pin`，并从 `server.toml` 中复制 `key` 到客户端配置。`init` 遇到任意目标文件已存在会直接失败，**不会覆盖**；不要删除已有证书/私钥重新 init，否则证书指纹会变化，所有客户端都要更新 `server_pin`。

### 3.2 配置服务端 `server.toml`

两种方式任选其一：

- **方式 A（推荐）**：直接编辑 `init` 生成的 `server.toml`，保留其中 `key`，按需修改 `listen`、`allow_tcp`、`allow_udp`。
- **方式 B**：用模板内容替换 `server.toml`，但必须把 `init` 生成的 `key` 填进去，且保留同目录的 `server-cert.pem`、`server-key.pem`。

通用配置示例：

```toml
listen = "0.0.0.0:2022"
# 可选：同时启用 TCP/TLS 隧道（UDP 被封锁时客户端可用 transport = "tcp"）
# listen_tcp = "0.0.0.0:2022"
# 可选：双栈监听（IPv4 + IPv6）
# listen = ["0.0.0.0:2022", "[::]:2022"]
key = "<与服务端 init 生成一致的 Base64 密钥>"
allow_tcp = [22, 8080, 3306, 25565]
allow_udp = [9000]
```

- `allow_*` 是**全局白名单**，空数组表示该协议全部拒绝。
- 目标端口由服务端固定连到 `127.0.0.1:<端口>`；协议没有目标 IP/域名，客户端无法改变目标主机。

饥荒双 shard（Master 地表 + Caves 洞穴）请直接使用 `dst-config/server.toml.example`：

```toml
listen = "0.0.0.0:2022"
key = "<与服务端 init 生成一致的 Base64 密钥>"
allow_tcp = []
allow_udp = [10999, 10998]
```

更详细的饥荒端口说明见 `dst-config/README.md`。

### 3.3 启动服务端

Linux（建议在部署目录内执行）：

```bash
./tunnel-server
# 或指定配置（相对路径以当前工作目录为准）
./tunnel-server -c ./server.toml
```

Windows：

```powershell
.\tunnel-server.exe
.\tunnel-server.exe -c .\server.toml
```

- 无 `-c` 时读取**可执行文件同目录**的 `server.toml`；`-c` 指定配置时，`server-cert.pem`、`server-key.pem` 固定从**该配置文件所在目录**读取。
- 服务端监听 `listen`（UDP/QUIC）与可选 `listen_tcp`（TCP/TLS）指定的地址，两项都支持字符串数组（示例为 `2022`）。
- 默认只需放行 `listen` 的 UDP 端口（如 `2022/UDP`）；启用 `listen_tcp` 时还需放行对应 TCP 端口。饥荒的 `10999`、`10998` 等业务端口不需要对公网开放，由服务端本机 `127.0.0.1` 访问。
- 找不到配置、证书/私钥或配置校验失败时会明确报错并非零退出，不会使用默认密钥或偷偷切换目录。

### 3.4 配置并启动客户端（每名玩家一份）

把 `tunnel-client(.exe)` 发给玩家。每名玩家复制 `examples/client.toml.example`（饥荒用 `dst-config/client.toml.example`）为 `client.toml`，填写三项：

```toml
server = "<服务端公网IP或域名>:2022"
# 可选，默认 "quic"；服务端启用 listen_tcp 且需走 TCP 时设为 "tcp"
# transport = "tcp"
key = "<与服务端相同的 key>"
server_pin = "<服务端 init 输出的 64 位指纹>"
bind = "127.0.0.1"
# 可选：同时绑定 IPv4/IPv6 本地地址
# bind = ["127.0.0.1", "::1"]
tcp = ["2222:22"]
udp = ["9000:9000"]
```

- `server` 是服务端公网地址 + 隧道端口；默认 `transport = "quic"` 对应 `listen` 的 UDP 端口，`transport = "tcp"` 对应 `listen_tcp` 的 TCP 端口。
- `key`、`server_pin` 必须分别与服务端 `key`、`init` 输出一致，两者缺一不可。
- 本地映射格式为 `"本地监听端口:服务端目标端口"`；服务端 `allow_tcp`/`allow_udp` 必须包含对应目标端口。
- `bind` 默认 `127.0.0.1`，只允许本机访问；改成网卡 IP 或 `0.0.0.0` 会让其他设备借用该映射权限，需自行加防火墙限制。
- 同协议内本地端口不能重复；TCP 和 UDP 可用相同数字端口。
- 不同机器上的多个客户端可使用相同本地端口映射到相同远程端口；同一台机器上同一绑定 IP 的端口不能重复，可用不同 `bind` 地址或不同本地端口。
- TCP 传输下 UDP 报文会变为可靠有序转发，可能增加延迟，仅建议在 UDP 被封锁时使用。

启动客户端：

```bash
./tunnel-client
./tunnel-client -c ./client.toml
# Windows: .\tunnel-client.exe [-c .\client.toml]
```

无 `-c` 时读取可执行文件同目录的 `client.toml`。启动成功日志类似：

```text
tunnel-client: ... tunnel established to <服务端地址>:2022
```

### 3.5 饥荒双 shard 玩家配置要点

- 一份客户端配置同时映射两个 UDP 端口：

```toml
udp = ["10999:10999", "10998:10998"]
tcp = []
```

- 每名玩家一台机器时，本地端口可直接用 `10999`、`10998`。
- **同一台机器同时运行多个玩家客户端**时，每个客户端的本地端口必须不同，例如第二个客户端使用：

```toml
udp = ["20999:10999", "20998:10998"]
```

- 如果服务端 `Master/server.ini` 或 `Caves/server.ini` 改了 `[NETWORK] server_port`，必须同步修改：服务端 `allow_udp` 和所有玩家客户端的 `udp` 远端目标端口。
- 不要把 `10888`（shard 间内部通信）或 Steam 内部端口 `27016`/`8766` 放进隧道映射；客户端只映射两个 shard 的游戏端口。
- 详见 `dst-config/README.md`。

---

## 4. 常见问题排查

| 现象/错误信息 | 原因与处理 |
|---|---|
| `authentication failed` / 服务端日志 `authentication failed` | 客户端与服务端 `key` 不一致，或模板占位符未替换。复制服务端 `server.toml` 中相同的 `key`。 |
| `certificate verification failed` / `fingerprint mismatch` | 客户端 `server_pin` 与服务端当前证书不匹配，或证书过期；重新从服务端 `init` 输出或证书文件核对指纹。 |
| 连接超时/反复重连 | 检查服务端进程是否运行、地址端口是否正确、云安全组与主机防火墙是否放行 UDP `2022`；客户端网络故障按 1、2、4…30 秒退避重试。 |
| `config ... field ...` / `unknown field` | 配置路径、字段名或类型错误，按提示修正；配置拒绝未知字段和占位符。 |
| `refusing to overwrite existing file` | `init` 发现已有 `server.toml`/证书/私钥，拒绝覆盖；不要删除生产密钥，改为编辑现有配置。 |
| `bind local listeners ... address already in use` | 本地监听端口被占用；修改 `tcp`/`udp` 中冒号前的本地端口，或停止占用进程。 |
| `server does not support QUIC datagrams` | 配置了 UDP 映射但服务端不支持 QUIC Datagram；请使用本发布包的新服务端并确认 UDP 未被拦截。 |
| 饥荒能连地表但进不了洞穴 | 检查客户端是否同时映射了 Caves 的 UDP 端口（默认 `10998`）、服务端 `allow_udp` 是否包含该端口、双方 `server_port` 是否一致。 |
| 能进游戏但地图/操作卡顿或偶发丢失 | 公网 UDP 本身可能丢包；QUIC Datagram 不重传、不做应用层分片，超大 UDP 包会被丢弃并计数而不截断。可在日志/状态中观察丢包，先排查公网质量。 |
| 客户端被其他设备访问到本地映射 | 保持 `bind = "127.0.0.1"`；如已改为 `0.0.0.0`，请用防火墙限制来源。 |

---

## 5. 安全与权限提醒

- Unix：`server.toml`、`server-key.pem`、`client.toml` 保持 `0600`；`server-cert.pem` 可为 `0644`。
- Windows：`init` 的权限参数不会设置 ACL，请用 `icacls` 限制真实配置和私钥；例如：

```powershell
icacls "C:\GoPortTunnel\server.toml" /inheritance:r /grant:r "$($env:USERNAME):F"
icacls "C:\GoPortTunnel\server-key.pem" /inheritance:r /grant:r "$($env:USERNAME):F"
icacls "C:\GoPortTunnel\client.toml" /inheritance:r /grant:r "$($env:USERNAME):F"
```

- 所有使用同一 `key` 的客户端共享同一份服务端白名单，权限相同；请按最小权限只放行必要端口。
- 日志按来源限频，不记录密钥、完整配置或业务载荷；仍请勿把 `client.toml`/`server.toml` 原文发到公开渠道。
- 修改配置后重启对应进程生效；普通启动不会自动更换密钥或证书。

更多协议、限额、构建/测试与开发说明见项目仓库的 `README.md`。
