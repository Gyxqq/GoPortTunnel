# GoPortTunnel 服务端配置（Don't Starve Together 双 shard）

使用前复制本文件为 `server.toml`（与 `tunnel-server` 可执行文件同目录，或用 `-c` 指定），并替换尖括号占位内容。真实配置、证书和私钥不要提交到仓库。

- 推荐先生成随机密钥、自签名证书和私钥：
  - Linux: `./tunnel-server init`
  - Windows: `tunnel-server.exe init`
- `init` 会在可执行文件同目录生成 `server.toml`、`server-cert.pem`、`server-key.pem`，并打印 `server_pin`。
- 把 `init` 生成的 `server.toml` 中的 `key` 填到下面的 `key`；把 `server_pin` 和 `key` 通过可信渠道复制到每个玩家的 `client.toml`。
- 可以用下面的模板覆盖 `init` 生成的 `server.toml`；`server-cert.pem` 和 `server-key.pem` 必须保留在同一目录，服务端启动时会从配置文件所在目录读取它们。

```toml
listen = "0.0.0.0:2022"

# 与所有客户端一致的共享密钥：32 字节随机数的标准 Base64 编码（44 字符）。
# 由 tunnel-server init 生成，不要使用空字符串或示例占位符。
key = "<双方填写相同的随机密钥>"

# 饥荒是 UDP 游戏；tunnel-server 只连接服务端本机 127.0.0.1:<端口>。
# 双 shard 默认：Master（地表）10999，Caves（洞穴）10998。
# 如果你的 server.ini 改过 server_port，请同步修改 allow_udp 和客户端 udp 映射。
allow_tcp = []

allow_udp = [10999, 10998]
```

## 饥荒双 shard 端口说明

| Shard | 配置位置 | 默认 UDP 端口 | 是否写入 `allow_udp` |
|---|---|---:|---|
| Master（地表） | `Master/server.ini` → `[NETWORK] server_port` | `10999` | 是 |
| Caves（洞穴） | `Caves/server.ini` → `[NETWORK] server_port` | `10998` | 是，开洞穴时 |
| shard 内部通信 | `[SHARD] master_port` | `10888` | 否，仅服务端本机 shard 间通信，不应暴露/映射 |
| Steam 内部 | `[STEAM] master_server_port` / `authentication_port` | `27016` / `8766` | 否，玩家隧道不需要 |

- 只运行单 shard（不开洞穴）时，可把 `allow_udp` 设为 `[10999]`。
- 公网防火墙只需要开放隧道本身的 `2022/UDP`；饥荒目标端口可以只监听远端回环/防火墙限制，不需要对公网逐一开放。
- 不要把 `master_port=10888` 和 Steam 内部端口写进隧道映射。

## 客户端配置

每名玩家使用 `client.toml.example` 复制为 `client.toml`，填写：

- `server`：服务端公网地址 + 隧道 UDP 端口，例如 `"8.137.200.4:2022"`
- `key`：与服务端相同的密钥
- `server_pin`：`init` 输出的 64 位十六进制证书指纹
- `udp`：两个 shard 的本地监听端口与远端端口映射

```toml
udp = ["10999:10999", "10998:10998"]
```

- 同一台机器只运行一个玩家客户端时，直接使用默认 `10999`、`10998` 本地端口。
- 同一台机器要同时运行多个玩家 `tunnel-client` 时，每个客户端的本地端口必须不同，例如第二个客户端使用：

```toml
udp = ["20999:10999", "20998:10998"]
```

- `bind` 保持 `127.0.0.1`；只有明确需要其他设备借用本机映射时才改为网卡 IP 或 `0.0.0.0`，并自行用防火墙限制。
- 玩家侧饥荒客户端需要同时通过这两条映射访问 Master 和 Caves；修改端口后重启 `tunnel-client` 生效。
