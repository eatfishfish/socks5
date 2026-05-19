package server

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"time"
)

// defaultDialer is a reusable TCP dialer with dual-stack fallback and longer timeout.
var defaultDialer = &net.Dialer{
	Timeout:       30 * time.Second,
	KeepAlive:     30 * time.Second,
	FallbackDelay: 300 * time.Millisecond, // Happy Eyeballs: try IPv6 first, fallback to IPv4 after 300ms
	DualStack:     true,
}

// UpstreamProxy represents a connection to an upstream proxy server.
type UpstreamProxy struct {
	Type     string // "socks5" or "http"
	Addr     string // host:port
	Username string
	Password string
	BufSize  int
	Pool     *UpstreamPool // pre-warmed connection pool
}

// NewUpstreamProxy creates a new UpstreamProxy.
// Pass nil-style values if no upstream is needed.
func NewUpstreamProxy(proxyType, addr, user, pass string, bufSize int) *UpstreamProxy {
	if proxyType == "" || addr == "" {
		return nil
	}
	proxy := &UpstreamProxy{
		Type:     proxyType,
		Addr:     addr,
		Username: user,
		Password: pass,
		BufSize:  bufSize,
	}
	// Create connection pool with 3 pre-warmed connections
	proxy.Pool = NewUpstreamPool(proxy, 3)
	return proxy
}

// Dial connects to the target address, either directly or through the upstream proxy.
// When using upstream, it uses a pre-warmed connection from the pool to save round trips.
// Retries once with a fresh connection if the pooled connection is stale.
func (u *UpstreamProxy) Dial(targetAddr string) (net.Conn, error) {
	if u == nil {
		// Direct connection with dual-stack support
		return defaultDialer.DialContext(context.Background(), "tcp", targetAddr)
	}

	// Try pre-warmed connection from pool
	wc, err := u.Pool.Get()
	if err == nil {
		conn, err := sendConnectRequest(wc, u, targetAddr)
		if err == nil {
			return conn, nil
		}
		// Pooled connection failed (likely stale) — log and fall through to fresh connect
		log.Printf("[%s] upstream pooled connection stale, retrying fresh: %v", u.Addr, err)
	}

	// Retry with a fresh connection
	log.Printf("[%s] creating fresh upstream connection", u.Addr)
	return warmAndConnect(u, targetAddr)
}

// warmAndConnect creates a fresh upstream connection and sends the CONNECT request.
func warmAndConnect(u *UpstreamProxy, targetAddr string) (net.Conn, error) {
	wc, err := warmUpstreamConn(u)
	if err != nil {
		return nil, fmt.Errorf("connect upstream %s: %w", u.Addr, err)
	}
	return sendConnectRequest(wc, u, targetAddr)
}

// skipAddr reads and discards a SOCKS5 address from conn based on the ATYP field.
// Allocates on stack — no shared mutable state across goroutines.
func skipAddr(conn net.Conn, atyp byte) error {
	switch atyp {
	case 0x01: // IPv4 (4+2=6 bytes)
		var buf [6]byte
		_, err := io.ReadFull(conn, buf[:])
		return err
	case 0x03: // DOMAINNAME
		var lenBuf [1]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return err
		}
		// Read domain + port in one shot
		rest := make([]byte, int(lenBuf[0])+2)
		_, err := io.ReadFull(conn, rest)
		return err
	case 0x04: // IPv6 (16+2=18 bytes)
		var buf [18]byte
		_, err := io.ReadFull(conn, buf[:])
		return err
	default:
		return fmt.Errorf("unknown ATYP: %d", atyp)
	}
}

// readAddrStr reads a SOCKS5 address from conn and returns the host:port string.
func readAddrStr(conn net.Conn, atyp byte) (string, error) {
	switch atyp {
	case 0x01: // IPv4
		var buf [6]byte
		if _, err := io.ReadFull(conn, buf[:]); err != nil {
			return "", err
		}
		return net.JoinHostPort(net.IP(buf[:4]).String(), strconv.Itoa(int(buf[4])<<8|int(buf[5]))), nil
	case 0x03: // DOMAINNAME
		var lenBuf [1]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return "", err
		}
		domainLen := int(lenBuf[0])
		// Allocate only what's needed
		domainBuf := make([]byte, domainLen+2)
		if _, err := io.ReadFull(conn, domainBuf); err != nil {
			return "", err
		}
		port := int(domainBuf[domainLen])<<8 | int(domainBuf[domainLen+1])
		return net.JoinHostPort(string(domainBuf[:domainLen]), strconv.Itoa(port)), nil
	case 0x04: // IPv6
		var buf [18]byte
		if _, err := io.ReadFull(conn, buf[:]); err != nil {
			return "", err
		}
		return net.JoinHostPort(net.IP(buf[:16]).String(), strconv.Itoa(int(buf[16])<<8|int(buf[17]))), nil
	default:
		return "", fmt.Errorf("unknown ATYP: %d", atyp)
	}
}
