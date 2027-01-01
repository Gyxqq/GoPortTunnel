# 饥荒（Don't Starve Together）双 shard 配置说明

本目录是给 **Master（地表）+ Caves（洞穴）双 shard** 饥荒服务器使用的独立配置包，包含服务端和玩家客户端的占位模板。

## 1. 两个需要映射的 UDP 游戏端口

| Shard | 配置文件 | 默认端口 | 是否写入隧道配置 |
|---|---|---:|---|
| Master（地表） | `Master/server.ini` → `[NETWORK] server_port` | **10999/UDP** | 是 |
| Caves（洞穴） | `Caves/server.ini` → `[NETWORK] server_port` | **10998/UDP** | 是（开洞穴时） |
| shard 内部通信 | `[SHARD] master_port` | `10888/UDP` | **否**，只用于服务端本机 shard 之间通信，不暴露公网、不写进客户端映射 |
| Steam 内部 | `[STEAM] master_server_port` / `authentication_port` | 常见 `27016` / `8766` | **否**，由服务端 Steam 后端使用，不是玩家隧道端口 |

- 只运行单 shard（不开洞穴）时，只映射 `10999`。
- 如果实际 `server.ini` 的 `server_port` 改了，必须同步更新：服务端 `allow_udp`、玩家客户端 `udp` 中冒号后的远端端口。
- 公网只需开放隧道端口（默认 `2022/UDP`），饥荒端口由远端本机 `127.0.0.1` 访问，不需要对公网逐一开放。

## 2. 服务端部署

把 `tunnel-server` / `tunnel-server.exe` 放到服务端目录，执行一次：

```bash
./tunnel-server init
# Windows: tunnel-server.exe init
```

记录输出的 `server_pin = "..."`，并在生成的 `server.toml` 中找到 `key`（标准 Base64，32 字节随机密钥）。同时生成以下文件，必须与 `server.toml` 放在同一目录：

- `server-cert.pem`：服务端证书（公钥指纹即 `server_pin`）
- `server-key.pem`：服务端私钥，**只留在服务端**

然后使用 `server.toml.example` 的内容编辑/保存为 `server.toml`：

```toml
listen = "0.0.0.0:2022"
key = "<填入 init 生成的 key>"
allow_tcp = []
allow_udp = [10999, 10998]
```

> 注意：如果先用 `init` 生成了 `server.toml`，不要直接再运行 `init`（会拒绝覆盖）；可以用模板内容覆盖 `server.toml` 并填入原 `key`，但必须保留 `server-cert.pem` 与 `server-key.pem`，否则指纹变化或无法启动。
>
> 也可以直接编辑 `init` 生成的 `server.toml`，把 `allow_tcp` 改为 `[]`、`allow_udp` 改为 `[10999, 10998]`、`listen` 改为 `"0.0.0.0:2022"`。
>
> 若玩家所在网络封锁 UDP，可在服务端增加 `listen_tcp = "0.0.0.0:2022"` 并放行 `2022/TCP`，玩家客户端设置 `transport = "tcp"`。注意 TCP 传输会重传 UDP 报文并可能造成延迟尖峰，仅在必要时启用。双栈可把 `listen` / `listen_tcp` 写为数组，例如 `["0.0.0.0:2022", "[::]:2022"]`。

启动服务端：

```bash
./tunnel-server
# 或指定配置（相对路径以当前工作目录为准）
./tunnel-server -c ./server.toml
```

确保公网防火墙/安全组放行 `2022/UDP`（UDP，不是 TCP）；若启用了 `listen_tcp`，同时放行 `2022/TCP`。

## 3. 每名玩家的客户端配置

每名玩家复制 `client.toml.example` 为 `client.toml`（放在 `tunnel-client(.exe)` 同目录，或用 `-c` 指定），填写：

```toml
server = "<服务端公网IP或域名>:2022"
key = "<与服务端相同的 key>"
server_pin = "<服务端 init 输出的 64 位指纹>"
bind = "127.0.0.1"
tcp = []
udp = ["10999:10999", "10998:10998"]
```

- `key` 是秘密，只发给玩家；`server_pin` 是公开指纹，用来防止客户端连到假服务端；两者都要填对。
- 每名玩家各自运行一个 `tunnel-client`，可以共用相同的 `key`/`server_pin`。
- 同一台机器运行多个玩家客户端时，本地监听端口必须不同，例如第二个客户端：

```toml
udp = ["20999:10999", "20998:10998"]
```

启动客户端：

```bash
./tunnel-client
# 或 ./tunnel-client -c ./client.toml
# Windows: .\tunnel-client.exe [-c .\client.toml]
```

## 4. 常见检查项

| 现象 | 检查 |
|---|---|
| `authentication failed` | 客户端与服务端 `key` 不一致，或还保留尖括号占位符 |
| `certificate verification failed ... fingerprint` | `server_pin` 与服务端当前 `server-cert.pem` 不匹配，或证书已过期 |
| 地表 Master 可进、洞穴 Caves 不可进 | 客户端是否同时映射 `10998`、服务端 `allow_udp` 是否包含 `10998`、双方 `server_port` 是否一致 |
| 隧道正常但目标不可达 | 饥荒对应 shard 是否真的监听在服务端本机 `127.0.0.1:<端口>`；不要把 shard 内部端口 `10888` 或 Steam 内部端口写进 `allow_udp` |
| 本地端口绑定失败 | 本地端口已被其他进程占用；改 `udp` 冒号前的本地端口，或关闭占用进程 |
| 客户端连接重试 | 检查服务端进程、公网地址和 UDP `2022` 防火墙；若使用 `transport = "tcp"` 则检查 TCP `2022`；客户端会按 1、2、4…30 秒退避重连 |

详细通用说明（`key`/`server_pin`/证书区别、Windows ACL、全部故障排查）见发布包根目录的 `README.md` 或仓库根目录的 `README.md`。
