package server

import (
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"

	"socks5/config"
)

// bufferPool is a global pool of relay buffers to reduce allocations.
func newBufferPool(bufSize int) *sync.Pool {
	return &sync.Pool{
		New: func() interface{} {
			buf := make([]byte, bufSize)
			return &buf
		},
	}
}

// Server is a SOCKS5 proxy server with optional upstream proxy chaining.
type Server struct {
	config     *config.Config
	proxy      *UpstreamProxy
	bufferPool *sync.Pool // reused relay buffers
}

// New creates a new SOCKS5 server from the given configuration.
func New(cfg *config.Config) *Server {
	var proxy *UpstreamProxy
	if cfg.HasUpstream() {
		proxy = NewUpstreamProxy(cfg.UpstreamType, cfg.UpstreamAddr, cfg.UpstreamUser, cfg.UpstreamPass, cfg.BufferSize)
	}
	return &Server{
		config:     cfg,
		proxy:      proxy,
		bufferPool: newBufferPool(cfg.BufferSize),
	}
}

// Run starts the SOCKS5 server and listens for incoming connections.
func (s *Server) Run() error {
	listener, err := net.Listen("tcp", s.config.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", s.config.ListenAddr, err)
	}
	defer listener.Close()

	log.Printf("SOCKS5 server listening on %s (auth: username/password)", s.config.ListenAddr)
	if s.proxy != nil {
		log.Printf("Upstream proxy: %s -> %s", s.proxy.Type, s.proxy.Addr)
	} else {
		log.Println("Upstream proxy: direct connection")
	}
	log.Printf("Buffer size: %d bytes", s.config.BufferSize)

	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Printf("accept error: %v", err)
			continue
		}
		go s.handleConnection(conn)
	}
}

func (s *Server) handleConnection(client net.Conn) {
	defer client.Close()

	// Set TCP keepalive for better connection handling
	if tcpConn, ok := client.(*net.TCPConn); ok {
		tcpConn.SetKeepAlive(true)
		tcpConn.SetKeepAlivePeriod(30 * time.Second)
		tcpConn.SetNoDelay(true) // disable Nagle's algorithm for lower latency
		// Increase socket buffer sizes for better throughput
		tcpConn.SetReadBuffer(s.config.BufferSize)
		tcpConn.SetWriteBuffer(s.config.BufferSize)
	}

	// Step 1: Negotiate method
	clientIP := client.RemoteAddr().String()

	if err := negotiateMethod(client); err != nil {
		log.Printf("[%s] method negotiation failed: %v", clientIP, err)
		return
	}

	// Step 2: Authenticate
	if err := doAuth(client, s.config.Username, s.config.Password); err != nil {
		log.Printf("[%s] auth failed: %v", clientIP, err)
		return
	}

	// Step 3: Read request
	cmd, targetAddr, err := s.readRequest(client)
	if err != nil {
		log.Printf("[%s] request parse failed: %v", clientIP, err)
		return
	}

	proxyAddr := "direct"
	if s.proxy != nil {
		proxyAddr = s.proxy.Addr
	}
	log.Printf("[%s] request received: cmd=%d target=%s via %s", clientIP, cmd, targetAddr, proxyAddr)

	switch cmd {
	case 0x01: // CONNECT
		s.handleTCPConnect(client, targetAddr)
	case 0x03: // UDP ASSOCIATE
		s.handleUDPAssociate(client, targetAddr)
	}
}

// handleTCPConnect handles a SOCKS5 CONNECT request.
func (s *Server) handleTCPConnect(client net.Conn, targetAddr string) {
	clientIP := client.RemoteAddr().String()
	log.Printf("[%s] TCP CONNECT -> %s", clientIP, targetAddr)

	// Connect to target (direct or via upstream)
	target, err := s.proxy.Dial(targetAddr)
	if err != nil {
		log.Printf("[%s] TCP CONNECT -> %s FAILED: %v", clientIP, targetAddr, err)
		s.sendReply(client, 0x04, nil, nil) // host unreachable
		return
	}
	defer target.Close()

	// Set TCP options on target connection
	if tcpConn, ok := target.(*net.TCPConn); ok {
		tcpConn.SetKeepAlive(true)
		tcpConn.SetKeepAlivePeriod(30 * time.Second)
		tcpConn.SetNoDelay(true)
		tcpConn.SetReadBuffer(s.config.BufferSize)
		tcpConn.SetWriteBuffer(s.config.BufferSize)
	}

	targetIP := target.RemoteAddr().String()
	log.Printf("[%s] TCP CONNECT -> %s (%s) ESTABLISHED", clientIP, targetAddr, targetIP)

	// Send success reply with standard 0.0.0.0:0 bind address
	if err := s.sendReply(client, 0x00, nil, nil); err != nil {
		log.Printf("[%s] send reply failed: %v", clientIP, err)
		return
	}

	// Bidirectional relay
	s.relayTCP(client, target, clientIP, targetAddr)
}

// handleUDPAssociate handles a SOCKS5 UDP ASSOCIATE request.
func (s *Server) handleUDPAssociate(client net.Conn, clientUDPEndpoint string) {
	clientIP := client.RemoteAddr().String()

	// Parse the client's requested UDP endpoint from the SOCKS5 request
	host, portStr, _ := net.SplitHostPort(clientUDPEndpoint)
	var clientUDPAddr *net.UDPAddr
	if host != "" && host != "0.0.0.0" {
		port, _ := net.LookupPort("udp", portStr)
		clientUDPAddr = &net.UDPAddr{IP: net.ParseIP(host), Port: port}
	}

	log.Printf("[%s] UDP ASSOCIATE requested (client UDP: %s)", clientIP, clientUDPEndpoint)

	relay := newUDPRelay(client, clientUDPAddr, s.config.BufferSize)
	localAddr, err := relay.Start()
	if err != nil {
		log.Printf("[%s] UDP relay start failed: %v", clientIP, err)
		s.sendReply(client, 0x04, nil, nil)
		return
	}

	log.Printf("[%s] UDP ASSOCIATE relay established at %s", clientIP, localAddr)

	// Send success reply with the UDP relay address
	if err := s.sendReply(client, 0x00, nil, localAddr); err != nil {
		log.Printf("[%s] send UDP reply failed: %v", clientIP, err)
		relay.Close()
		return
	}

	// Block until the TCP control connection closes
	// Use io.Copy to /dev/null-like pattern instead of busy-loop reading 1 byte
	io.Copy(io.Discard, client)

	log.Printf("[%s] UDP ASSOCIATE CLOSED", clientIP)
}

// readRequest reads and parses a SOCKS5 client request.
// Returns the command (0x01=CONNECT, 0x03=UDP ASSOCIATE),
// the target address in "host:port" format,
// the UDP relay address for UDP ASSOCIATE (if applicable).
func (s *Server) readRequest(conn net.Conn) (cmd byte, targetAddr string, err error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return 0, "", fmt.Errorf("read request header: %w", err)
	}

	ver := header[0]
	cmd = header[1]
	atyp := header[3]

	if ver != 0x05 {
		return 0, "", fmt.Errorf("unsupported request version: %d", ver)
	}

	switch cmd {
	case 0x01: // CONNECT
		addr, e := readAddrStr(conn, atyp)
		if e != nil {
			return 0, "", e
		}
		return cmd, addr, nil

	case 0x02: // BIND
		return 0, "", fmt.Errorf("BIND command not supported")

	case 0x03: // UDP ASSOCIATE
		// Read the address the client will use for UDP (may be 0.0.0.0:0)
		addr, e := readAddrStr(conn, atyp)
		if e != nil {
			return 0, "", e
		}
		return cmd, addr, nil

	default:
		return 0, "", fmt.Errorf("unknown command: %d", cmd)
	}
}

// sendReply sends a SOCKS5 reply to the client.
// For CONNECT, BND.ADDR is always 0.0.0.0:0 (standard practice — the client
// does not use bind address for TCP tunnels).
// For UDP ASSOCIATE, udpAddr contains the actual relay address.
func (s *Server) sendReply(conn net.Conn, rep byte, bindAddr net.Addr, udpAddr *net.UDPAddr) error {
	bindHost := "0.0.0.0"
	bindPort := 0

	if udpAddr != nil {
		// For UDP ASSOCIATE, send the actual relay address
		bindHost = udpAddr.IP.String()
		bindPort = udpAddr.Port
	}

	reply := []byte{0x05, rep, 0x00} // VER, REP, RSV

	if ip := net.ParseIP(bindHost); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			reply = append(reply, 0x01) // IPv4
			reply = append(reply, ip4...)
		} else {
			reply = append(reply, 0x04) // IPv6
			reply = append(reply, ip.To16()...)
		}
	} else {
		reply = append(reply, 0x01) // fallback to IPv4 0.0.0.0
		reply = append(reply, net.IPv4zero.To4()...)
	}

	reply = append(reply, byte(bindPort>>8), byte(bindPort))

	_, err := conn.Write(reply)
	return err
}

// relayTCP performs bidirectional data transfer between client and target.
// Uses two goroutines for full-duplex forwarding with proper half-close handling.
// Each direction is closed independently: when client finishes uploading, only
// target's write side is closed; when target finishes downloading, only client's
// write side is closed. This correctly supports protocols like HTTP where the
// client half-closes after sending a request and the server continues responding.
// A 5-minute idle timeout triggers a force-close to clean up stalled connections.
// Buffers are obtained from a sync.Pool to reduce GC pressure.
func (s *Server) relayTCP(client, target net.Conn, clientIP, targetAddr string) {
	pool := s.bufferPool
	var wg sync.WaitGroup
	wg.Add(2)

	// Pre-allocate buffers outside goroutines to reduce closure allocation overhead
	buf1 := pool.Get().(*[]byte)
	buf2 := pool.Get().(*[]byte)

	// Shared done channel — when one direction errors out, the other is force-closed
	done := make(chan struct{})
	forceClose := func() {
		select {
		case <-done:
		default:
			close(done)
		}
	}

	// Client -> Target (upload direction)
	go func(buf *[]byte) {
		defer wg.Done()
		defer pool.Put(buf)
		_, err := io.CopyBuffer(target, client, *buf)
		// Client done sending — half-close target's write side so the server
		// knows the request is complete (e.g., end of HTTP request body).
		if err == nil {
			if tcpTarget, ok := target.(*net.TCPConn); ok {
				tcpTarget.CloseWrite()
			}
		} else {
			forceClose()
		}
	}(buf1)

	// Target -> Client (download direction)
	go func(buf *[]byte) {
		defer wg.Done()
		defer pool.Put(buf)
		_, err := io.CopyBuffer(client, target, *buf)
		if err == nil {
			if tcpClient, ok := client.(*net.TCPConn); ok {
				tcpClient.CloseWrite()
			}
		} else {
			forceClose()
		}
	}(buf2)

	// Idle timeout: if neither direction finishes within 5 minutes, force-close
	idleTimer := time.NewTimer(5 * time.Minute)
	doneCh := make(chan struct{})
	go func() {
		wg.Wait()
		close(doneCh)
	}()

	select {
	case <-doneCh:
		// Both directions completed naturally
		idleTimer.Stop()
	case <-done:
		// One direction failed — force-close everything
		idleTimer.Stop()
		client.Close()
		target.Close()
		// Wait briefly for goroutines to finish
		select {
		case <-doneCh:
		case <-time.After(2 * time.Second):
		}
	case <-idleTimer.C:
		// Idle timeout — force-close everything
		client.Close()
		target.Close()
		select {
		case <-doneCh:
		case <-time.After(2 * time.Second):
		}
	}

	log.Printf("[%s] TCP CONNECT -> %s CLOSED", clientIP, targetAddr)
}
