package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"sync"
	"time"
)

// Pre-defined byte patterns for HTTP CONNECT response parsing (avoids string allocations)
var (
	crlfcrlf = []byte("\r\n\r\n")
	okStatus = []byte("200")
)

// warmedConn is a pre-initialized connection to the upstream proxy.
// It has completed TCP handshake + SOCKS5 method negotiation + auth.
type warmedConn struct {
	conn net.Conn
}

// warmUpstreamConn creates a new connection to the upstream proxy
// and performs the initial handshake + authentication (no CONNECT request yet).
func warmUpstreamConn(proxy *UpstreamProxy) (*warmedConn, error) {
	conn, err := defaultDialer.DialContext(context.Background(), "tcp", proxy.Addr)
	if err != nil {
		return nil, fmt.Errorf("dial upstream %s: %w", proxy.Addr, err)
	}

	// Set TCP no-delay on upstream connection
	if tcp, ok := conn.(*net.TCPConn); ok {
		tcp.SetNoDelay(true)
		tcp.SetKeepAlive(true)
		tcp.SetKeepAlivePeriod(30 * time.Second)
		tcp.SetReadBuffer(proxy.BufSize)
		tcp.SetWriteBuffer(proxy.BufSize)
	}

	switch proxy.Type {
	case "socks5":
		if err := warmSocks5(conn, proxy); err != nil {
			conn.Close()
			return nil, err
		}
	case "http":
		if err := warmHTTP(conn, proxy); err != nil {
			conn.Close()
			return nil, err
		}
	}

	return &warmedConn{conn: conn}, nil
}

// warmSocks5 performs SOCKS5 handshake + auth on an upstream connection.
// After this, the connection is ready to accept CONNECT requests.
func warmSocks5(conn net.Conn, proxy *UpstreamProxy) error {
	// --- Method negotiation ---
	methods := []byte{MethodNoAuth}
	if proxy.Username != "" {
		methods = []byte{MethodUserPass}
	}
	if _, err := conn.Write([]byte{0x05, byte(len(methods)), methods[0]}); err != nil {
		return fmt.Errorf("handshake write: %w", err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return fmt.Errorf("handshake read: %w", err)
	}
	if resp[0] != 0x05 {
		return fmt.Errorf("unsupported version: %d", resp[0])
	}

	// --- Auth if needed ---
	if resp[1] == MethodUserPass {
		if proxy.Username == "" {
			return fmt.Errorf("upstream requires auth but no credentials")
		}
		msg := make([]byte, 0, 3+len(proxy.Username)+len(proxy.Password))
		msg = append(msg, 0x01, byte(len(proxy.Username)))
		msg = append(msg, proxy.Username...)
		msg = append(msg, byte(len(proxy.Password)))
		msg = append(msg, proxy.Password...)
		if _, err := conn.Write(msg); err != nil {
			return fmt.Errorf("auth write: %w", err)
		}
		if _, err := io.ReadFull(conn, resp[:2]); err != nil {
			return fmt.Errorf("auth read: %w", err)
		}
		if resp[1] != 0x00 {
			return fmt.Errorf("upstream auth rejected")
		}
	} else if resp[1] == MethodNoAcceptable {
		return fmt.Errorf("upstream: no acceptable auth method")
	}
	return nil
}

// warmHTTP performs a generic CONNECT setup on an HTTP upstream.
// HTTP upstream doesn't have a handshake - we just connect.
// The actual CONNECT request is sent per-target.
func warmHTTP(conn net.Conn, proxy *UpstreamProxy) error {
	// HTTP proxy: just keep the connection alive.
	// The CONNECT request is sent with each target tunnel.
	return nil
}

// sendConnectRequest sends the SOCKS5 CONNECT request on a warmed connection
// and reads the response. For HTTP upstreams, sends the HTTP CONNECT request.
func sendConnectRequest(wc *warmedConn, proxy *UpstreamProxy, targetAddr string) (net.Conn, error) {
	switch proxy.Type {
	case "socks5":
		return sendSocks5Connect(wc.conn, targetAddr)
	case "http":
		return sendHTTPConnect(wc.conn, proxy, targetAddr)
	default:
		return nil, fmt.Errorf("unknown upstream type: %s", proxy.Type)
	}
}

func sendSocks5Connect(conn net.Conn, targetAddr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("split target %q: %w", targetAddr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("parse port %q: %w", portStr, err)
	}

	// Build CONNECT request with pre-allocated buffer
	// Max size: 3 + 1 + 4(IPv4) + 2 = 10 for IPv4
	//           3 + 1 + 16(IPv6) + 2 = 22 for IPv6
	//           3 + 1 + 1 + 255(domain) + 2 = 262 for domain
	buf := make([]byte, 0, 262)
	buf = append(buf, 0x05, 0x01, 0x00) // VER=5, CMD=CONNECT, RSV=0

	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			buf = append(buf, 0x01) // ATYP=IPv4
			buf = append(buf, ip4...)
		} else {
			buf = append(buf, 0x04) // ATYP=IPv6
			buf = append(buf, ip.To16()...)
		}
	} else {
		buf = append(buf, 0x03, byte(len(host))) // ATYP=DOMAINNAME
		buf = append(buf, host...)
	}
	buf = append(buf, byte(port>>8), byte(port))

	if _, err := conn.Write(buf); err != nil {
		conn.Close()
		return nil, fmt.Errorf("connect write: %w", err)
	}

	// Read response header
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		conn.Close()
		return nil, fmt.Errorf("connect read header: %w", err)
	}
	if header[0] != 0x05 || header[1] != 0x00 {
		conn.Close()
		return nil, fmt.Errorf("connect failed, rep=%d", header[1])
	}

	// Skip BND.ADDR
	if err := skipAddr(conn, header[3]); err != nil {
		conn.Close()
		return nil, fmt.Errorf("read bind addr: %w", err)
	}

	return conn, nil
}

func sendHTTPConnect(conn net.Conn, proxy *UpstreamProxy, targetAddr string) (net.Conn, error) {
	// Pre-allocate buffer with estimated size to avoid reallocations
	// "CONNECT " + targetAddr + " HTTP/1.1\r\nHost: " + targetAddr + "\r\n" + auth + "\r\n"
	estLen := 40 + len(targetAddr)*2
	if proxy.Username != "" {
		estLen += 50 + len(proxy.Username) + len(proxy.Password) // base64 expands ~1.37x
	}
	buf := make([]byte, 0, estLen)
	buf = append(buf, "CONNECT "...)
	buf = append(buf, targetAddr...)
	buf = append(buf, " HTTP/1.1\r\nHost: "...)
	buf = append(buf, targetAddr...)
	buf = append(buf, "\r\n"...)
	if proxy.Username != "" {
		auth := base64.StdEncoding.EncodeToString([]byte(proxy.Username + ":" + proxy.Password))
		buf = append(buf, "Proxy-Authorization: Basic "...)
		buf = append(buf, auth...)
		buf = append(buf, "\r\n"...)
	}
	buf = append(buf, "\r\n"...)

	if _, err := conn.Write(buf); err != nil {
		conn.Close()
		return nil, fmt.Errorf("http CONNECT write: %w", err)
	}

	// Read response until \r\n\r\n (end of headers), with timeout
	conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	respBuf := make([]byte, 4096)
	total := 0
	for total < len(respBuf) {
		n, err := conn.Read(respBuf[total:])
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("http CONNECT read: %w", err)
		}
		total += n

		// Check for end of headers using byte search (avoids string allocation)
		if bytes.Index(respBuf[:total], crlfcrlf) >= 0 {
			break
		}
	}

	// Clear the read deadline — data relay should not have a timeout
	conn.SetDeadline(time.Time{})

	// Check for "200" in the response
	if !bytes.Contains(respBuf[:total], okStatus) {
		conn.Close()
		limit := total
		if limit > 120 {
			limit = 120
		}
		return nil, fmt.Errorf("http CONNECT failed: %s", string(respBuf[:limit]))
	}

	return conn, nil
}

// UpstreamPool is a pool of pre-warmed upstream proxy connections.
type UpstreamPool struct {
	proxy   *UpstreamProxy
	warmed  chan *warmedConn
	minIdle int
	mu      sync.Mutex
	quit    chan struct{}
	wg      sync.WaitGroup

	lastLogMu sync.Mutex
	lastLog   time.Time // last time we logged a warm error
}

// NewUpstreamPool creates a new pool with the given number of pre-warmed connections.
// If upstream is nil, returns nil (no pooling needed).
func NewUpstreamPool(proxy *UpstreamProxy, minIdle int) *UpstreamPool {
	if proxy == nil {
		return nil
	}
	if minIdle <= 0 {
		minIdle = 3
	}

	pool := &UpstreamPool{
		proxy:   proxy,
		warmed:  make(chan *warmedConn, minIdle*2),
		minIdle: minIdle,
		quit:    make(chan struct{}),
	}

	// Start background replenisher (handles initial warm-up too)
	pool.wg.Add(1)
	go pool.replenisher()

	return pool
}

// Get retrieves a warmed connection from the pool, or creates one on-demand.
func (p *UpstreamPool) Get() (*warmedConn, error) {
	if p == nil {
		return nil, nil
	}

	select {
	case wc := <-p.warmed:
		return wc, nil
	default:
		// Pool empty, create one on the fly (silent on error, caller handles it)
		return warmUpstreamConn(p.proxy)
	}
}

// logWarmError logs a warm failure at most once every 30 seconds to avoid log spam.
func (p *UpstreamPool) logWarmError(err error) {
	p.lastLogMu.Lock()
	defer p.lastLogMu.Unlock()
	if time.Since(p.lastLog) < 30*time.Second {
		return
	}
	p.lastLog = time.Now()
	log.Printf("[pool] warm upstream %s failed (retrying in background): %v", p.proxy.Addr, err)
}

// tryWarm attempts to warm one connection. Returns true if successful.
func (p *UpstreamPool) tryWarm() bool {
	wc, err := warmUpstreamConn(p.proxy)
	if err != nil {
		p.logWarmError(err)
		return false
	}
	select {
	case p.warmed <- wc:
		return true
	case <-p.quit:
		wc.conn.Close()
		return false
	}
}

// replenisher keeps the pool filled to minIdle with exponential backoff on failures.
// Only spawns one warm goroutine at a time to avoid flooding on persistent failures.
func (p *UpstreamPool) replenisher() {
	defer p.wg.Done()
	interval := 1 * time.Second
	maxInterval := 30 * time.Second

	// Reusable timer to avoid allocating a new one each iteration
	timer := time.NewTimer(0)
	if !timer.Stop() {
		<-timer.C
	}
	defer timer.Stop()

	for {
		select {
		case <-p.quit:
			return
		default:
		}

		idle := len(p.warmed)
		if idle >= p.minIdle {
			interval = 1 * time.Second
			timer.Reset(interval)
			select {
			case <-p.quit:
				return
			case <-timer.C:
			}
			continue
		}

		// Warm one connection at a time
		ok := p.tryWarm()

		timer.Reset(interval)
		select {
		case <-p.quit:
			return
		case <-timer.C:
			if !ok {
				// Failed, exponential backoff
				interval *= 2
				if interval > maxInterval {
					interval = maxInterval
				}
			} else {
				interval = 1 * time.Second
			}
		}
	}
}

// Close shuts down the pool and closes all connections.
func (p *UpstreamPool) Close() {
	if p == nil {
		return
	}
	close(p.quit)
	p.wg.Wait()

	// Drain and close remaining connections
	for {
		select {
		case wc := <-p.warmed:
			wc.conn.Close()
		default:
			return
		}
	}
}
