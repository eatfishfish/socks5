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

## 性能调优

    # 增大缓冲区（默认 64KB）
    ./socks5 --user myuser --pass mypass --buffer 131072

    # 自定义日志目录（不写文件用 ""）
    ./socks5 --user myuser --pass mypass --log-dir /var/log/socks5

## 完整示例

    socks5.exe --user 123 --pass 234 \
      --upstream-type http --upstream-addr 127.0.0.1:7890 \
      --listen :65531 --buffer 131072 --log-dir logs

## 功能

- SOCKS5 TCP CONNECT（支持 IPv4/IPv6/域名）
- SOCKS5 UDP ASSOCIATE（UDP 中继）
- 用户名/密码认证（RFC 1929）
- 上游代理链：SOCKS5 或 HTTP CONNECT
- 上游连接池预热（减少握手延迟）
- 日志按日轮转，自动清理

## 参数说明

    --listen          监听地址（默认 :1080）
    --user            客户端认证用户名（必填）
    --pass            客户端认证密码（必填）
    --upstream-type   上游代理类型：socks5 或 http
    --upstream-addr   上游代理地址 host:port
    --upstream-user   上游代理用户名（可选）
    --upstream-pass   上游代理密码（可选）
    --log-dir         日志目录（默认 logs，传 "" 禁用文件日志）
    --buffer          复制缓冲区字节数（默认 65536 = 64KB）
