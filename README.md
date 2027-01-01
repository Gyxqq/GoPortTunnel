# GoPortTunnel

GoPortTunnel 是一个基于 Go、QUIC（quic-go）以及 TLS 1.3 over TCP 的 TCP / UDP 端口转发隧道，包含两个独立程序：

- `tunnel-server`：在配置的一个或多个 UDP 地址上监听 QUIC 隧道，并可同时在配置的一个或多个 TCP 地址上监听 TLS 1.3 隧道；两类传输进入同一套认证、白名单与转发逻辑。服务端仅连接服务器本机已有的 `127.0.0.1:目标端口` 服务，不监听任何业务端口。
- `tunnel-client`：主动连接服务端（默认 QUIC/UDP，可用 `transport = "tcp"` 选择 TLS/TCP），建立长期隧道，把本地监听端口映射到服务端白名单内的目标端口；客户端可同时在多个本地 IP 地址上绑定相同映射，从而支持 IPv4/IPv6 双栈监听。

无需虚拟网卡、路由表修改、数据库、账号体系或管理后台。所有持有同一共享密钥的客户端权限相同，服务端只维护一份全局端口白名单。

---

## 目录结构

```text
.
├── AGENTS.md
├── README.md
├── go.mod / go.sum                 # 固定依赖版本
├── cmd/
│   ├── server/main.go              # tunnel-server 入口
│   └── client/main.go              # tunnel-client 入口
├── internal/
│   ├── app/                        # 命令行参数、默认配置定位、init、信号
│   ├── auth/                       # 共享密钥、证书生成、指纹校验、TLS 配置
│   ├── config/                     # server.toml / client.toml 严格解析与校验
│   ├── protocol/                   # 控制帧、错误码、UDP Datagram 编解码
│   ├── tcpmux/                     # TCP 传输上的多路复用流（流控/半关闭/重置）
│   ├── forward/                    # TCP 双向转发/半关闭、UDP 会话管理
│   ├── server/                     # 服务端 QUIC/TCP 监听、认证、转发
│   ├── client/                     # 客户端拨号（QUIC/TCP）、退避重连、本地监听、转发
│   └── logx/                       # 有界限频日志
├── examples/
│   ├── server.toml.example         # 带占位符的通用示例
│   └── client.toml.example
├── dst-config/
│   ├── README.md                   # 饥荒双 shard 部署说明
│   ├── server.toml.example         # 饥荒服务端配置模板（allow_udp 10999/10998）
│   └── client.toml.example         # 饥荒玩家客户端配置模板
├── release/
│   └── README.md                   # 发布包内使用的简明部署/排障说明
├── .github/
│   └── workflows/
│       └── release.yml             # Tag/手动触发的 GitHub Actions 发布流
├── scripts/
│   ├── build.sh                    # Bash 构建脚本
│   ├── build.ps1                   # PowerShell 构建脚本
│   ├── package.sh                  # Bash Release 打包脚本
│   ├── package.ps1                 # PowerShell Release 打包脚本
│   └── releasepack/                # 跨平台 zip/tar.gz 打包工具（保留 Linux 执行位）
└── dist/                           # 构建产物（已被 .gitignore 忽略）
    ├── windows-amd64/
    ├── linux-amd64/
    └── release/                    # Release 压缩包与独立饥荒配置
```

真实配置 `server.toml`、`client.toml`、证书、私钥和 `dist/` 均已加入 `.gitignore`，仓库只提交带占位符的示例文件。

---

## 构建

依赖版本固定在 `go.mod` / `go.sum`：

- `github.com/quic-go/quic-go v0.67.0`
- `github.com/BurntSushi/toml v1.6.0`

TCP/TLS 传输的多路复用层由仓库内 `internal/tcpmux` 实现，不引入额外第三方依赖；TLS 1.3 使用 Go 标准库 `crypto/tls`。

需要 Go 1.26.x（`go.mod` 声明 Go 1.26.4）。

### Bash

```bash
./scripts/build.sh
```

脚本等价于：

```bash
set -eu
go test ./...
go vet ./...
for os in windows linux; do
  ext=""
  if [ "$os" = windows ]; then ext=".exe"; fi
  out="dist/$os-amd64"
  mkdir -p "$out"
  for role in server client; do
    CGO_ENABLED=0 GOOS="$os" GOARCH=amd64 go build -trimpath \
      -o "$out/tunnel-$role$ext" "./cmd/$role"
  done
done
```

默认目标架构为 `amd64`，可通过环境变量覆盖，例如：

```bash
GOARCH=arm64 ./scripts/build.sh          # 输出到 dist/<os>-arm64/
```

### PowerShell

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1
$env:GOARCH = "arm64"; .\scripts\build.ps1
```

### 产物

默认生成四个可执行文件：

- `dist/windows-amd64/tunnel-server.exe`
- `dist/windows-amd64/tunnel-client.exe`
- `dist/linux-amd64/tunnel-server`
- `dist/linux-amd64/tunnel-client`

### Release 打包（Windows / Linux 双端）

生成包含服务端与客户端、中文说明、示例配置及饥荒专用配置的发布包：

```bash
bash scripts/package.sh
# 或
powershell -ExecutionPolicy Bypass -File .\scripts\package.ps1
```

默认按 `amd64` 打包，支持覆盖架构，例如：

```bash
GOARCH=arm64 bash scripts/package.sh
```

若目标架构的构建产物不存在，打包脚本会先调用构建脚本。默认输出到 `dist/release/`：

| 文件/目录 | 内容 |
|---|---|
| `goporttunnel-windows-amd64.zip` | Windows 双端：`tunnel-server.exe`、`tunnel-client.exe`、`README.md`（发布包简明使用说明，源文件 `release/README.md`）、`examples/`、`dst-config/` |
| `goporttunnel-linux-amd64.tar.gz` | Linux 双端：`tunnel-server`、`tunnel-client`（保留 `0755` 执行位）、`README.md`（发布包简明使用说明，源文件 `release/README.md`）、`examples/`、`dst-config/` |
| `goporttunnel-dst-config.zip` | 单独一份饥荒配置包：`dst-config/{README.md,server.toml.example,client.toml.example}` |
| `dst-config/` | 解压好的独立饥荒配置目录，可直接查看/复制 |
| `SHA256SUMS.txt` | 上述三个归档的 SHA-256 校验值 |

归档内均带顶层目录（如 `goporttunnel-linux-amd64/`、`dst-config/`）。发布包里的 `README.md` 是面向部署者的简明说明（源文件 `release/README.md`，包含包内容、`key`/`server_pin`/证书区别、初始化步骤、饥荒双端口配置与排障）；`dst-config/README.md` 是饥荒专用说明。`dist/` 包含二进制与校验文件，按 `.gitignore` 不提交到 Git；仓库中只提交配置模板、说明和打包脚本。

### GitHub Actions 发布流

`.github/workflows/release.yml` 在 **推送 `v*` Tag** 或 **手动触发 `workflow_dispatch`** 时运行（`contents: write` 权限）：

1. 校验 Tag 格式：`vMAJOR.MINOR.PATCH` 或带 `-alpha`/`-beta`/`-rc` 等预发布后缀的版本（任意 `-` 后缀按 prerelease 处理）；若 Tag 已存在但指向其他提交则失败。
2. 在 `ubuntu-latest` + `go.mod` 指定 Go 版本上执行 `GOARCH=amd64 bash scripts/package.sh`（`go test ./...`、`go vet ./...`、Windows/Linux 交叉编译、`releasepack` 打包）。
3. 校验 `SHA256SUMS.txt`、压缩包成员，以及 Linux `tar.gz` 中 `tunnel-server`/`tunnel-client` 的 `0755` 执行位。
4. 创建 GitHub Release（预发布 Tag 自动标记 prerelease，`--generate-notes` 生成说明），上传：
   - `goporttunnel-windows-amd64.zip`
   - `goporttunnel-linux-amd64.tar.gz`
   - `goporttunnel-dst-config.zip`
   - `SHA256SUMS.txt`
5. 若同名 Release 已存在，改为 `gh release upload --clobber` 覆盖资产，便于重跑失败任务。

正常发版只需打 Tag 并推送：

```bash
git tag v1.0.0
git push origin v1.0.0
```

也可以在 GitHub Actions 页面手动触发 `Release` 工作流并填写 `tag`（如 `v1.0.0`）：若该 Tag 不存在，会在触发工作流的提交上创建；若已存在，则必须与当前提交一致，避免误发旧代码。预发布可直接推 `v1.0.0-rc.1`。

---

## 快速开始

### 1. 服务端初始化（只执行一次）

将 `tunnel-server` 放到期望的部署目录后执行：

```bash
./tunnel-server init
# Windows: tunnel-server.exe init
```

`init` 在**可执行文件所在目录**生成：

- `server.toml`：已填写新生成的共享密钥，`allow_tcp` / `allow_udp` 为空列表（默认全部拒绝）。
- `server-cert.pem`：自签名服务端证书（ECDSA P-256，有效期 10 年）。
- `server-key.pem`：服务端私钥。

行为约束：

- 共享密钥由 `crypto/rand` 生成 32 字节后以标准 Base64 编码写入 `server.toml`。
- 只要上述任意一个文件已存在，`init` 立即报错并以非零状态退出，不覆盖任何文件，也不产生部分文件。
- 基准目录也可以通过 `tunnel-server init -c <配置路径>` 指定：配置写到该路径，证书和私钥写在与该配置相同的目录。
- Unix 上 `server.toml` 与 `server-key.pem` 权限为 `0600`，`server-cert.pem` 为 `0644`。
- 标准输出会打印 64 位十六进制证书公钥指纹（`server_pin = "..."`），即证书 `RawSubjectPublicKeyInfo` 的 SHA-256。该指纹是公开信息，用于客户端确认服务端身份。
- `init` 不打印共享密钥原文；管理员从 `server.toml` 中取出 `key`，通过可信渠道与指纹一起复制到客户端配置。

### 2. 编辑配置

服务端默认拒绝一切端口，按需填写白名单：

```toml
listen = "0.0.0.0:7000"
# 可选：同时启用 TCP/TLS 隧道，或一次列出 IPv4/IPv6 多地址
# listen = ["0.0.0.0:7000", "[::]:7000"]
# listen_tcp = ["0.0.0.0:7000", "[::]:7000"]
key = "<init 生成的标准 Base64 字符串>"
allow_tcp = [22, 8080, 3306, 25565]
allow_udp = [9000]
```

客户端配置（放到客户端可执行文件同目录，或通过 `-c` 指定）：

```toml
server = "203.0.113.10:7000"
# 可选，默认 "quic"；设为 "tcp" 时使用 TLS 1.3 over TCP（server 指向 listen_tcp 端口）
# transport = "tcp"
key = "<与服务端相同的 key>"
server_pin = "<服务端 init 输出的 64 位十六进制指纹>"
bind = "127.0.0.1"
# 可选：同时在 IPv4 与 IPv6 回环地址上绑定同一映射（双栈）
# bind = ["127.0.0.1", "::1"]
tcp = ["2222:22", "8080:8080", "3306:3306", "25565:25565"]
udp = ["9000:9000"]
```

`examples/` 下的示例文件全部使用尖括号占位符，直接加载会被配置校验拒绝。

### 3. 启动

```bash
# 在任意工作目录启动均可；无参数时读取可执行文件同目录的 server.toml / client.toml
./tunnel-server
./tunnel-client

# 或显式指定配置；相对路径以当前工作目录为准
./tunnel-server -c ./conf/server.toml
./tunnel-client -c ../client/client.toml
```

访问客户端 `127.0.0.1:2222` 即通过隧道访问服务端的 `127.0.0.1:22`；访问客户端 `127.0.0.1:9000/udp` 访问服务端 `127.0.0.1:9000/udp`。

---

## 饥荒（Don't Starve Together）双 shard 配置

仓库提供独立的饥荒配置目录 `dst-config/`（Release 包内的 `dst-config/` 与 `goporttunnel-dst-config.zip` 内容相同）：

- `dst-config/server.toml.example`：服务端模板，`listen = "0.0.0.0:2022"`、`allow_tcp = []`、`allow_udp = [10999, 10998]`
- `dst-config/client.toml.example`：玩家客户端模板，`tcp = []`、`udp = ["10999:10999", "10998:10998"]`
- `dst-config/README.md`：双 shard 端口与部署步骤

饥荒双 shard 默认对玩家开放两个 UDP 游戏端口：

| Shard | 配置位置 | 默认 UDP 端口 |
|---|---|---:|
| Master（地表） | `Master/server.ini` → `[NETWORK] server_port` | `10999` |
| Caves（洞穴） | `Caves/server.ini` → `[NETWORK] server_port` | `10998` |
| shard 间通信 | `[SHARD] master_port` | `10888`，仅服务端内部，不走隧道/不暴露公网 |
| Steam 内部 | `[STEAM] master_server_port` / `authentication_port` | `27016` / `8766`，不需要玩家隧道映射 |

使用步骤：

1. 服务端执行 `tunnel-server init` 生成随机密钥、自签名证书和私钥，记录输出的 `server_pin`，并从生成配置中复制 `key`。
2. 用 `dst-config/server.toml.example` 的内容配置服务端 `server.toml`，填写 `key`；保留同目录的 `server-cert.pem`、`server-key.pem`。如实际 `server.ini` 的 `server_port` 不是默认值，同步修改 `allow_udp`。
3. 每名玩家把 `dst-config/client.toml.example` 复制为 `client.toml`（放在 `tunnel-client` 同目录或用 `-c` 指定），填写 `server`、`key`、`server_pin`。
4. 所有玩家都能同时映射 `10999` 和 `10998` 两个 UDP 端口；同一台机器运行多个玩家客户端时，为每个客户端配置不同的本地端口，例如 `20999:10999` 与 `20998:10998`。
5. 服务端防火墙只需开放隧道端口 `2022/UDP`；饥荒业务端口只由服务端本机 `127.0.0.1` 访问，不需要额外公网开放。

详细说明见 `dst-config/README.md`。模板中的尖括号占位符不能直接启动，必须替换为真实密钥、指纹和地址；真实配置、证书和私钥不要提交到仓库。

---

## 配置约定

### 配置定位

- 无 `-c` 参数时，程序用 `os.Executable()` 加 `filepath.Dir` 定位可执行文件目录，分别读取其中的 `server.toml` / `client.toml`。
- `-c <path>` 可覆盖配置路径；命令行相对路径以**当前工作目录**为准。
- 服务端的证书 `server-cert.pem` 和私钥 `server-key.pem` 固定从**配置文件所在目录**读取（等价于“配置内相对路径以配置所在目录为准”）；`init -c` 也按此规则写入。
- 找不到配置或证书时明确报错并退出，不会切换到其他目录、不会自动生成文件、也不会使用默认密钥。
- 配置只读一次，修改后需重启进程生效。

### server.toml

| 字段 | 类型 | 说明 |
|---|---|---|
| `listen` | 字符串或字符串数组 | UDP/QUIC 监听地址，每项必须是 `IP:端口`（IPv4 或 `[IPv6]:端口`），端口 1–65535；不接受主机名。可选，但 `listen` 与 `listen_tcp` 至少一项非空；`listen = []` 表示不启用 QUIC。 |
| `listen_tcp` | 字符串或字符串数组 | 可选，TCP/TLS 隧道监听地址，格式同 `listen`。`[]` 表示不启用 TCP 传输；可与 `listen` 使用相同端口号（协议不同）。 |
| `key` | 字符串 | 共享密钥：32 字节随机数的标准 Base64 编码（44 字符）。空值、占位符、长度不符均拒绝。 |
| `allow_tcp` | 整数数组 | 允许的 TCP 目标端口（1–65535）。必填；空数组 `[]` 表示拒绝全部 TCP。 |
| `allow_udp` | 整数数组 | 允许的 UDP 目标端口（1–65535）。必填；空数组 `[]` 表示拒绝全部 UDP。 |

拒绝未知字段、同协议重复端口、同一字段内重复监听地址和类型错误。TCP 与 UDP 白名单相互独立，同一数字端口可以分别出现在两个列表中。双栈监听可写 `listen = ["0.0.0.0:7000", "[::]:7000"]`（或 `listen = "0.0.0.0:7000"` + `listen_tcp = "[::]:7000"`）；地址按地址族显式绑定 `udp4`/`udp6` 或 `tcp4`/`tcp6`。

### client.toml

| 字段 | 类型 | 说明 |
|---|---|---|
| `server` | 字符串 | 服务端地址 `主机:端口`（IP、IPv6 或主机名），与 `transport` 选择的传输协议一致。 |
| `transport` | 字符串 | 可选，默认 `"quic"`（`server` 指向 `listen` 的 UDP 端口）；设为 `"tcp"` 时使用 TLS 1.3 over TCP（`server` 指向 `listen_tcp` 的 TCP 端口）。 |
| `key` | 字符串 | 与服务端相同的共享密钥（标准 Base64，32 字节）。 |
| `server_pin` | 字符串 | 服务端证书公钥指纹，64 位十六进制（大小写均可）。 |
| `bind` | 字符串或字符串数组 | 可选，默认 `["127.0.0.1"]`；每项必须是 IP 地址。每个映射会在所有列出的地址上各绑定一个监听器；显式填写网卡 IP、`0.0.0.0` 或 `::` 才会允许其他设备访问。 |
| `tcp` | 字符串数组 | 每条为 `"本地监听端口:服务端目标端口"`。必填，可为 `[]`。 |
| `udp` | 字符串数组 | 同上，用于 UDP。必填，可为 `[]`。 |

校验规则：

- 拒绝未知字段、空密钥、占位密钥、格式错误的指纹、非法地址、端口超出 1–65535 或非数字、非法的 `transport`。
- `bind` 不允许为空数组；同一地址在列表内重复（含 IPv4 映射形式）拒绝。
- 同协议内重复的本地监听端口拒绝；TCP 和 UDP 使用相同本地端口号允许。
- 多个客户端可在不同主机上使用相同的本地端口号映射到相同的远程端口；同一台主机上同一绑定 IP 的同一端口仍受操作系统唯一绑定限制，可改用不同 `bind` 地址（例如一个客户端绑定 `127.0.0.1`、另一个绑定 `::1`），或在每个客户端配置不同的本地端口。
- 任一本地映射绑定失败时，会关闭此前已打开的全部监听器并明确报错，进程以非零状态退出。
- 配置错误输出会包含配置文件路径和字段名（数组项为 `tcp[i]` / `udp[i]`），并以非零状态退出。

> **权限借用提示**：客户端监听端口只应绑定到 `127.0.0.1`。如果显式设置 `bind = "0.0.0.0"` 或某个网卡 IP，任何能访问该本地监听端口的设备都可以借用该隧道的服务端白名单权限。请配合主机防火墙、网络 ACL 和最小化映射使用。

### Windows 文件权限

Go 的 `0600` 权限参数在 Windows 上不会设置 ACL，`init` 只保证创建文件本身。部署时请用 `icacls` 限制真实配置、私钥和客户端密钥的访问，例如以当前用户运行：

```powershell
icacls "C:\GoPortTunnel\server.toml" /inheritance:r /grant:r "$($env:USERNAME):F"
icacls "C:\GoPortTunnel\server-key.pem" /inheritance:r /grant:r "$($env:USERNAME):F"
icacls "C:\GoPortTunnel\client.toml" /inheritance:r /grant:r "$($env:USERNAME):F"
icacls "C:\GoPortTunnel\server-cert.pem" /inheritance:r /grant:r "$($env:USERNAME):R"
```

若作为 Windows 服务运行，请把授权主体换成对应的服务账号（例如 `NT AUTHORITY\LocalService`），并确保管理员组与普通用户不能读取私钥和密钥。Unix 上请保持 `server.toml`、`server-key.pem` 以及手工创建的 `client.toml` 为 `0600`。

---

## 安全模型与访问控制

- **单一共享密钥 + 单一全局白名单**：所有持有同一密钥的客户端权限相同；没有账号、角色、设备注册、逐客户端授权或规则表达式。轮换时同时更新服务端和所有客户端配置并重启。
- **目标固定为服务端回环地址**：客户端协议只提交“协议 + 目标端口”。服务端自行构造 `127.0.0.1:<target port>`，协议中没有目标 IP、域名或 URL 字段，修改客户端也无法改变目标主机。
- **认证先于业务**：QUIC 传输服务端要求客户端在第一个双向流上发送认证请求，5 秒内未完成则关闭连接；TCP 传输在 TLS 1.3 握手后发送同格式的认证帧，同样在 5 秒认证限时内完成。认证成功前不会处理任何 TCP 流、UDP 数据报或业务流。
- **逐项检查权限**：认证成功后，服务端对**每个 TCP 建流**、**每个 UDP 数据报**（QUIC Datagram 或 TCP 传输的 Datagram 帧）分别检查 `allow_tcp` / `allow_udp`。越权 TCP 只拒绝该流；越权 UDP 直接丢弃，不影响整条隧道。
- **认证失败关闭隧道**：错误密钥、错误协议版本、畸形认证帧都会返回错误响应并关闭连接；TLS 指纹校验失败在握手阶段立即终止。
- **TLS 1.3 与证书公钥固定**：QUIC 传输协商 ALPN `goporttunnel/1`，TCP 传输协商 ALPN `goporttunnel-tcp/1`；两种传输都使用同一份自签名服务端证书/私钥，客户端不依赖系统 CA，而是在 `VerifyPeerCertificate` 回调中强制检查：对端证书存在、当前处于有效期、`RawSubjectPublicKeyInfo` 的 SHA-256 与 `server_pin` 常量时间相等。任何一项失败立即中止握手；不存在无条件跳过校验的配置项。
- **禁用 0-RTT**：客户端只使用普通 QUIC 握手（不调用 early dial），服务端 `Allow0RTT = false`；TCP 传输为普通 TLS 1.3 握手，不支持 early data。
- **固定长度常量时间比较密钥**：配置解析时 Base64 解码为固定 32 字节 `[32]byte`，服务端用 `crypto/subtle.ConstantTimeCompare` 比对。
- **日志**：认证失败、越权请求、畸形报文、超限、拨号失败等均按 key+IP 限频（默认每 5 秒最多一条，并统计被抑制条数；记录表有上限）。日志不包含密钥、完整配置或业务载荷；`auth.Key` 的格式化输出也做了脱敏。协议错误只记录来源地址、端口与原因。

---

## 协议摘要（v1）

所有整数字段均为无符号网络字节序（大端）。

### 控制帧

固定 8 字节头部 + 负载：

| 偏移 | 长度 | 字段 |
|---|---|---|
| 0 | 1 | 版本，必须为 `1` |
| 1 | 1 | 类型 |
| 2 | 2 | 保留，必须为 `0` |
| 4 | 4 | 负载长度（`uint32`） |
| 8 | N | 负载 |

读取时用 `io.ReadFull` 读取固定头，先检查版本、保留字段和长度上限，再分配内存。最大控制帧负载 8192 字节；每条流握手帧最大 64 字节。

| 类型值 | 名称 | 方向/位置 | 负载 |
|---|---|---|---|
| 1 | `Auth` | 客户端 → 服务端，首个双向控制流 | 32 字节原始共享密钥 |
| 2 | `AuthOK` | 服务端 → 客户端 | `uint16 tcp_count`、`tcp_count` 个 `uint16` 端口、`uint16 udp_count`、`udp_count` 个 `uint16` 端口 |
| 3 | `Error` | 双向 | `uint16` 错误码 |
| 4 | `TCPOpen` | 客户端 → 服务端，每条 TCP 连接独立双向流 | `uint16` 目标端口 |
| 5 | `TCPOK` | 服务端 → 客户端，同一流 | 空 |
| 6 | `Ping` | 客户端 → 服务端，控制流 | 空 |
| 7 | `Pong` | 服务端 → 客户端，控制流 | 空 |

- 每个白名单最多 1024 个端口，保证 `AuthOK` 不超过单帧上限。
- 错误码：`1` 不支持的协议版本、`2` 认证失败、`3` 畸形请求、`4` 端口不允许、`5` 目标不可达、`6` 隧道限额、`7` 不支持的操作、`8` 服务端内部错误。
- 客户端认证成功后校验自己的每个映射都包含在返回的允许列表中，全部通过后才开始绑定本地监听端口。

### TCP 转发

1. 客户端为每个本地 TCP 连接新开一条独立 QUIC 双向流，发送 `TCPOpen`（仅目标端口）。
2. 服务端检查 `allow_tcp`；越权返回 `Error(4)` 并只关闭该流。
3. 服务端限时（默认 5 秒）拨号 `127.0.0.1:目标端口`；失败返回 `Error(5)`，不影响隧道。
4. 成功返回 `TCPOK` 后，双方在该流与 TCP 连接之间双向复制字节。
5. 支持半关闭：本地读到 EOF 时关闭 QUIC 流的写方向（FIN）；流读方向 EOF 时对 TCP 调用 `CloseWrite`。另一方向继续传输；只有发生错误时才双向中止。
6. 单个目标不可达不会断开整条隧道；旧 TCP 连接断开后由应用自行重建。

### UDP 转发

每个 UDP 报文使用一个 QUIC Datagram（保留报文边界），固定 8 字节头部：

| 偏移 | 长度 | 字段 |
|---|---|---|
| 0 | 1 | 版本，必须为 `1` |
| 1 | 1 | 类型，必须为 `1`（数据） |
| 2 | 2 | 目标端口（1–65535） |
| 4 | 4 | 会话 ID（`uint32`） |
| 8 | N | UDP 载荷 |

- 客户端按（本地监听地址、来源 IP、来源端口）分配会话 ID；同一来源复用会话，不同来源使用不同 ID。不同隧道各自独立编号，可以出现相同会话 ID。加入本地监听地址后，多 `bind` 地址复用同一端口号时会话互不混淆。
- 服务端按（隧道实例、目标端口、会话 ID）维护独立的已连接 UDP socket，目标固定为 `127.0.0.1:目标端口`；响应沿原隧道发回，并在客户端按（目标端口、会话 ID）写回原始来源地址。不同客户端之间不会串包。
- 服务端对每个收到的数据报重新检查 `allow_udp`。
- 双端 UDP 会话空闲 60 秒回收并关闭服务端目标 socket。
- 每条隧道默认上限：并发 TCP 流 256、UDP 会话 128；超出时拒绝新流 / 丢弃新会话报文并计数。
- 不做应用层分片：QUIC Datagram 放不下的报文（包括客户端发出的本地 UDP 大包或服务端目标返回的过大响应）直接丢弃并计数，**绝不截断后转发**。`transport = "tcp"` 时 UDP 报文改走 `FrameDatagram`（最大 65543 字节），可承载任意合法 UDP 载荷但语义变为可靠有序，详见下一节。
- 存在 UDP 映射但 QUIC 握手协商不支持 Datagram 时，客户端明确报错并以非零状态退出，不开放本地监听。

### TCP/TLS 传输（`transport = "tcp"`）

服务端 `listen_tcp` 接受 TCP 连接后先完成 TLS 1.3 握手（证书/指纹校验与 QUIC 相同，ALPN `goporttunnel-tcp/1`），随后在 TLS 字节流上交换与 QUIC 控制流相同的 8 字节帧格式 `Auth` / `AuthOK`（或 `Error`）。认证成功后连接切换为 `internal/tcpmux` 多路复用层，所有上层消息仍是相同的协议帧：

1. **复用帧**：12 字节固定头（版本 `1`、类型、2 字节保留为 0、`uint32` 流 ID、`uint32` 负载长度），负载上限 32 KiB。类型：`1 Open`（仅客户端发起）、`2 Data`、`3 Fin`（半关闭写方向）、`4 Reset`（双向中止）、`5 WindowUpdate`（`uint32` 字节额度）。流 ID 从 1 递增且不可复用；服务端收到非递增 ID、零 ID、错误保留位、未知类型或超长帧时关闭整条隧道。
2. **流控**：每条流每个方向初始窗口 256 KiB；接收方在消费满 128 KiB 后发送 `WindowUpdate` 归还额度；超出窗口或非法额度更新视为协议错误。
3. **控制流**：客户端打开的第一条流发送 `Ping` / 服务端回 `Pong`，与 QUIC 传输的保活逻辑一致；服务端读超时 30 秒、客户端等 `Pong` 超时 15 秒。
4. **TCP 映射**：每个本地 TCP 连接打开一条独立复用流，流内先发 `TCPOpen`（`uint16` 目标端口），服务端检查白名单、拨号 `127.0.0.1:目标端口` 后回 `TCPOK` 或 `Error`，随后在该流上双向传输原始字节；半关闭映射为 `Fin` 与 TCP `CloseWrite`，错误中止发送 `Reset` 并关闭本地/目标连接。
5. **UDP 映射**：存在 UDP 映射时，客户端在认证后额外打开一条复用流并发送 `FrameUDPStream`（类型 `8`）；此后每个 UDP 报文作为 `FrameDatagram`（类型 `9`，负载为同样的 8 字节 Datagram 头 + UDP 载荷，最大 65543 字节）承载在这条流上，双向复用同一条流。服务端仍按（隧道实例、目标端口、会话 ID）隔离会话并在每个报文上检查 `allow_udp`。报文边界保留、帧大小可容纳任意合法 UDP 载荷（不再受 QUIC Datagram 路径 MTU 限制）；代价是 UDP 在该传输上变为**可靠有序**，底层 TCP 丢包会造成队头阻塞和重传延迟，适合能容忍 TCP 语义的 UDP 应用，不适合低延迟实时游戏等严格 UDP 场景。
6. **限额**：每条隧道 TCP 并发流上限仍为 `256`，UDP 会话上限 `128`，超出时 TCP 拒绝该流、UDP 丢弃新会话报文并计数；复用层另有 `MaxTCPStreams + 16` 的并发流硬上限保护内存。
7. **重连**：TCP/TLS 隧道断开后与 QUIC 传输一样关闭旧复用流、本地连接和 UDP 会话；客户端按相同退避重连并重新认证，本地监听器保持绑定。

### 超时、限额与退避

| 项目 | 默认值 |
|---|---|
| 服务端认证超时（QUIC 从接受到认证成功；TCP 含 TLS 握手与认证） | 5 秒 |
| 客户端等待认证响应 | 5 秒 |
| TCP 拨号超时 | 5 秒 |
| 服务端读取 TCP 请求帧超时 | 10 秒 |
| UDP 会话空闲回收（双端） | 60 秒 |
| QUIC 握手空闲超时 / 连接空闲超时 / keepalive | 5s / 30s / 10s |
| TCP 传输 TLS 握手/认证超时 / 服务端控制流读超时 / TCP keepalive | 5s / 30s / 10s |
| 客户端应用层 Ping / 控制流读超时 | 5s / 15s |
| 网络故障重连退避 | 1、2、4、8、16、30 秒递增，最大 30 秒，乘以 0.8–1.0 随机抖动，不突破 30 秒上限 |
| 帧负载上限 / 流握手帧上限 | 8192 / 64 字节 |
| 每协议白名单上限 | 1024 端口 |
| 每条隧道 TCP 流 / UDP 会话上限 | 256 / 128 |

---

## 运行行为

- **启动顺序**：客户端先完成 TLS 证书固定校验与共享密钥认证，再校验返回的白名单，之后才绑定本地监听；服务端认证完成前不访问业务服务。
- **双栈与多地址**：服务端 `listen` / `listen_tcp` 与客户端 `bind` 均支持单值或数组；数组内每项独立绑定，任意一项绑定失败时关闭已打开的监听器并报错。IPv6 通配/回环地址按 `udp6`/`tcp6` 显式绑定，真正的双栈请同时列出 IPv4 与 IPv6 地址（如 `["0.0.0.0:7000", "[::]:7000"]`）。客户端在同一映射的所有 `bind` 地址上绑定相同本地端口号；不同主机（或不同本地地址）上的多个客户端可使用同一本地端口号映射到相同远程端口，互不串流、服务端按隧道实例隔离 UDP 会话。
- **错误分类**：认证失败、证书指纹/有效期错误、白名单拒绝、配置错误、本地监听绑定失败属于终止错误，打印明确信息并以非零状态退出。网络故障（拨号失败、连接中断）按退避重试。
- **断线与重连**：隧道断开时客户端清空当前隧道引用，关闭旧连接（QUIC 或 TCP/TLS）、旧流、复用会话和所有 UDP 会话/定时器，回收 goroutine；重连并重新认证后恢复映射。旧 TCP 连接被关闭，新连接由应用重建。本地监听器在首次成功认证后保持绑定；断线期间新到本地连接会被立即关闭。
- **优雅退出**：支持 Ctrl+C；Linux/Unix 额外处理 `SIGTERM`。退出时关闭监听器、活动隧道与本地端口；测试验证退出后相关 TCP/UDP 端口可立即重新绑定。
- **静态配置**：修改配置后重启生效；普通启动不会自动更换密钥或证书。

---

## 测试

```bash
go test ./...
go vet ./...
go test -race ./...     # 需要本机具备 C 编译器（CGO）
```

测试覆盖（全部使用回环地址、临时端口和进程内 TCP/UDP 回显/自定义服务，无需公网、管理员权限或 SSH/MySQL）：

- **配置与初始化**：合法/非法 server.toml 与 client.toml、未知字段、缺失字段、类型错误、空/占位密钥、错误指纹、主机名/非法地址、端口越界、同协议重复本地端口、TCP/UDP 同号允许、默认 `bind=127.0.0.1`、`listen`/`listen_tcp`/`bind` 数组与重复地址拒绝、`transport` 校验、示例占位配置被拒绝；`init` 生成文件/指纹/权限、重复初始化与任一已有文件存在时拒绝覆盖且不产生残留。
- **认证与安全**：错误密钥、错误指纹退出且不开放监听；未认证请求（超大认证长度、首帧不是认证帧、短认证负载、错误版本、非零保留位、不打开流超时）不触达目标；默认认证超时为 5 秒；认证后绕过客户端本地校验直接发越权 TCP/UDP 请求被拒绝/丢弃且目标未收到连接/报文；同号端口跨协议权限独立；畸形控制/流帧与 UDP 数据报；Datagram 协商失败明确退出；限频日志不泄露密钥。
- **转发功能**：真实 QUIC 隧道上两个客户端各自映射 4 个 TCP 服务与 1 个 UDP 服务，并发发送不同内容逐一校验；TCP 双向半关闭；目标不可达不影响隧道；TCP 流限额；UDP 多来源、会话复用与隔离、不同隧道相同会话 ID；UDP 会话限额、空闲超时回收、超限报文丢弃计数且不截断；断线重连恢复映射与旧连接关闭；退出后端口可重新绑定。
- **TCP/TLS 传输（`internal/tcpmux` 单测 + 集成）**：流控窗口阻塞与归还、`Write` 截止时间、大流数据、双向半关闭（`Fin`）、`Reset`、并发流限额、畸形复用帧/非法流 ID/超长帧关闭会话；真实 TLS/TCP 隧道上 TCP 大载荷（跨窗口更新）与并发、TCP 双向半关闭、UDP 多来源与大载荷（跨复用帧）转发、TCP 流限额与释放、错误密钥/错误证书指纹/认证超时、绕过客户端本地校验直发越权 TCP/UDP 被拒绝且目标零收包、畸形首帧拒绝、TCP-only 服务端、断线重连与端口释放。
- **双栈与多地址**：服务端同时绑定 `listen`/`listen_tcp` 的 IPv4 与 IPv6 回环地址并分别验证地址族；两个客户端在不同本地地址（`127.0.0.1` 与 `::1`）使用相同本地端口映射到相同 TCP/UDP 目标并并发校验；单一客户端 `bind = ["127.0.0.1", "::1"]` 双地址绑定在同一本地端口上同时服务 IPv4/IPv6 TCP 与 UDP；IPv6 TCP 隧道端点上的 TCP/UDP 转发。
- **命令行与进程级验收**：从不同工作目录无参数启动构建出的真实可执行文件（验证默认配置在可执行文件目录）、`-c` 相对路径（当前工作目录）启动、服务端端口冲突、客户端本地端口绑定失败并关闭已打开监听器、重复初始化、缺失配置、占位示例配置错误信息。

---

## 已知限制

- 目标主机固定为服务端 IPv4 回环 `127.0.0.1`；即使隧道监听、客户端绑定或上游连接使用 IPv6，也不支持转发到 `[::1]`、其他主机、局域网 IP 或 Unix socket（服务端 TCP 拨号显式使用 `tcp4`，UDP 目标 socket 使用 `udp4`）。
- 所有客户端共享一个密钥和一份全局端口白名单，权限完全相同；不支持逐客户端权限、审计后台、管理 API、数据库或热重载。
- QUIC 传输的 UDP 不做应用层分片；超出 QUIC Datagram 能力的报文会被丢弃并计数，需要大 UDP 载荷的应用可改用 `transport = "tcp"`（但会失去 UDP 的不可靠语义）。TCP 传输上的 UDP 报文为可靠有序帧，底层丢包会造成队头阻塞与重传延迟。
- TCP/TLS 传输要求服务端开放 TCP 端口；不同网络对 TCP/UDP 的放行与限速策略不同，客户端需按环境选择 `transport` 与 `server` 地址。
- 服务端证书自签名，依赖管理员通过可信渠道分发指纹；不提供自动证书轮换或 ACME。
- 客户端本地监听器只用于本机或受信网络；配置为 `0.0.0.0` 时任何能连上本地监听端口的设备均可借用其映射权限，需自行用防火墙限制。
- 客户端断线期间本地监听端口仍保持绑定，但新连接会被关闭，直到重新认证成功。
- 双栈不是单个 socket 的通配双栈：每项监听地址按地址族显式绑定，需要在 `listen`/`listen_tcp` 中同时列出 IPv4 与 IPv6 地址；客户端多地址绑定同理在 `bind` 数组中列出每个地址。
- 同一台主机上多个客户端进程绑定同一 `bind` IP 与同一本地端口仍会绑定失败（操作系统限制）；不同主机或不同绑定地址可共享相同端口号。

---

## 验收环境说明

本项目在 Windows amd64（`win32 10.0.26200`）上使用 Go 1.26.4 完成编译、单元测试、集成测试、进程级命令行验收以及 Windows/Linux 交叉编译。`go test -race ./...` 需要 CGO 与本机 C 编译器（如 gcc）；不支持/未安装时 Go 会在构建 `runtime/cgo` 阶段报错。Linux 可执行文件为 `CGO_ENABLED=0` 交叉编译产物，其实际运行与 Unix `SIGTERM` 行为仍需在 Linux 主机上验证；Windows 上的 Ctrl+C 由 `os/signal` 的 `os.Interrupt` 处理。
