# socks5
SOCKS5 代理服务器 — 使用说明
================================

## 构建

    go build -o socks5 .

Windows 下生成 socks5.exe

## 基本使用（用户密码认证）

    ./socks5 --user myuser --pass mypass

默认监听 :1080，日志按日保存到 ./logs/ 目录（保留 30 天）

## 通过上游 SOCKS5 代理转发

    ./socks5 --user myuser --pass mypass \
      --upstream-type socks5 --upstream-addr 1.2.3.4:1080 \
      --upstream-user upuser --upstream-pass uppass

## 通过上游 HTTP 代理转发

    ./socks5 --user myuser --pass mypass \
      --upstream-type http --upstream-addr 1.2.3.4:3128

## 固定 UDP 中继端口

    ./socks5 --user myuser --pass mypass --udp-port 40000

仅允许 UDP 业务转发时，加上 `--udp-only`：

    ./socks5 --user myuser --pass mypass --udp-port 40000 --udp-only

此模式拒绝 TCP CONNECT（返回 SOCKS5 错误码 0x07），仍需要 TCP 连接完成认证、申请 UDP 中继并维持会话。客户端须支持 SOCKS5 UDP ASSOCIATE；TCP 业务不会自动转换为 UDP。UDP 转发直连目标，此模式不创建上游 TCP 代理连接池。

所有 UDP ASSOCIATE 会话共享服务端 UDP 40000 端口。默认 `--udp-port 0` 保持每个会话随机分配端口及独立来源校验。

共享端口采用按 IP 授权的兼容模式：仅允许已认证并申请 UDP ASSOCIATE 的 TCP 客户端 IP 转发。忽略请求中声明的客户端 UDP 端口，按实际有效 UDP 包的来源 IP:端口创建独立映射，回复返回原来源。支持同一 IP 下多个控制连接和多个 UDP 来源，不再因重复声明 443 或未声明端口而冲突。

双向收发会刷新映射的活跃时间，连续空闲 120 秒后自动清理（每秒检查）；控制连接仍存活时，新数据可重建映射。一条 TCP 控制连接断开不会影响同 IP 的其他会话；该 IP 最后一条控制连接断开时，立即停止转发并清理全部映射。此模式按 IP 共享授权，同一 NAT 公网 IP 下的设备也共享授权，无法严格隔离每条 TCP 会话。

防火墙放行 TCP 监听端口及 UDP 40000 入站，并允许代理访问目标 UDP 地址及其回包。固定的是客户端访问的中继端口，访问目标的出站 UDP socket 仍使用系统分配的源端口。服务端位于 NAT 后时，需映射 UDP 40000，客户端须使用服务端公网地址。TCP 控制连接仍须保留；UDP 仍然直连目标，不经上游代理。

## 缓冲区和日志

    # 增大缓冲区（默认 64KB）
    ./socks5 --user myuser --pass mypass --buffer 131072

    # 自定义日志目录（不写文件用 ""）
    ./socks5 --user myuser --pass mypass --log-dir /var/log/socks5

## 完整示例

    socks5.exe --user 123 --pass 234 --upstream-type http --upstream-addr 127.0.0.1:7890 --listen :65531 --buffer 131072 --log-dir logs

## 功能

- SOCKS5 TCP CONNECT（支持 IPv4/IPv6/域名）
- SOCKS5 UDP ASSOCIATE（UDP 中继）
- 用户名/密码认证（RFC 1929）
- 上游代理链：SOCKS5 或 HTTP CONNECT
- 上游连接池预热（减少握手延迟）
- 日志按日轮转，自动清理

## 参数说明

    --listen          监听地址（默认 :1080）
    --udp-port        共享 UDP 中继端口（0-65535，默认 0：每个会话随机端口）
    --udp-only        仅允许 UDP 业务转发，拒绝 TCP CONNECT（默认关闭）
    --user            客户端认证用户名（必填）
    --pass            客户端认证密码（必填）
    --upstream-type   上游代理类型：socks5 或 http
    --upstream-addr   上游代理地址 host:port
    --upstream-user   上游代理用户名（可选）
    --upstream-pass   上游代理密码（可选）
    --log-dir         日志目录（默认 logs，传 "" 禁用文件日志）
    --buffer          复制缓冲区字节数（默认 65536 = 64KB）
