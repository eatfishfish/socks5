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
	sharedUDP  *udpDispatcher
}

// New creates a new SOCKS5 server from the given configuration.
func New(cfg *config.Config) *Server {
	var proxy *UpstreamProxy
	if cfg.HasUpstream() && !cfg.UDPOnly {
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
	if s.config.UDPPort != 0 {
		s.sharedUDP, err = newUDPDispatcher(s.config.UDPPort)
		if err != nil {
			return fmt.Errorf("shared UDP listener: %w", err)
		}
		defer s.sharedUDP.Close()
		log.Printf("Shared UDP relay listening on %s", s.sharedUDP.conn.LocalAddr())
	}

	log.Printf("SOCKS5 server listening on %s (auth: username/password)", s.config.ListenAddr)
	if s.proxy != nil {
		log.Printf("Upstream proxy: %s -> %s", s.proxy.Type, s.proxy.Addr)
	} else {
		log.Println("Upstream proxy: direct connection")
	}
	log.Printf("Buffer size: %d bytes", s.config.BufferSize)
	if s.config.UDPOnly {
		log.Println("UDP-only mode: TCP CONNECT disabled; TCP control connections remain enabled")
	}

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
		if s.config.UDPOnly {
			log.Printf("[%s] TCP CONNECT rejected in UDP-only mode: %s", clientIP, targetAddr)
			s.sendReply(client, 0x07, nil, nil) // command not supported
			return
		}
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
	_, portStr, _ := net.SplitHostPort(clientUDPEndpoint)
	port, _ := net.LookupPort("udp", portStr)
	clientUDPAddr := &net.UDPAddr{Port: port}

	log.Printf("[%s] UDP ASSOCIATE requested (client UDP: %s)", clientIP, clientUDPEndpoint)

	relay := newUDPRelay(client, clientUDPAddr, s.config.BufferSize)
	var localAddr *net.UDPAddr
	var err error
	if s.sharedUDP != nil {
		localAddr, err = s.sharedUDP.register(relay)
	} else {
		localAddr, err = relay.Start()
	}
	if err != nil {
		log.Printf("[%s] UDP relay start failed: %v", clientIP, err)
		s.sendReply(client, 0x04, nil, nil)
		return
	}
	defer relay.Close()
	// Advertise the reachable local interface, rather than a wildcard address.
	if tcpAddr, ok := client.LocalAddr().(*net.TCPAddr); ok && tcpAddr.IP.To4() != nil {
		localAddr = &net.UDPAddr{IP: tcpAddr.IP, Port: localAddr.Port}
	}

	log.Printf("[%s] UDP ASSOCIATE relay established at %s", clientIP, localAddr)

	// Send success reply with the UDP relay address
	if err := s.sendReply(client, 0x00, nil, localAddr); err != nil {
		log.Printf("[%s] send UDP reply failed: %v", clientIP, err)
		relay.Close()
		return
	}

	// The relay owns the TCP control reader and closes done on disconnect.
	<-relay.done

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
	s.relayTCPWithIdleTimeout(client, target, clientIP, targetAddr, 5*time.Minute)
}

// activityConn hides optional io.Copy fast paths so all transferred bytes pass
// through Read/Write and update the shared idle clock.
type activityConn struct {
	net.Conn
	touch func()
}

func (c activityConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.touch()
	}
	return n, err
}

func (c activityConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.touch()
	}
	return n, err
}

func (s *Server) relayTCPWithIdleTimeout(client, target net.Conn, clientIP, targetAddr string, idleTimeout time.Duration) {
	pool := s.bufferPool
	var activityMu sync.Mutex
	lastActivity := time.Now()
	touch := func() {
		activityMu.Lock()
		lastActivity = time.Now()
		activityMu.Unlock()
	}
	clientIO := activityConn{Conn: client, touch: touch}
	targetIO := activityConn{Conn: target, touch: touch}
	var wg sync.WaitGroup
	wg.Add(2)

	// Pre-allocate buffers outside goroutines to reduce closure allocation overhead
	buf1 := pool.Get().(*[]byte)
	buf2 := pool.Get().(*[]byte)

	// Shared done channel — when one direction errors out, the other is force-closed
	done := make(chan struct{})
	var closeOnce sync.Once
	forceClose := func() {
		closeOnce.Do(func() { close(done) })
	}

	// Client -> Target (upload direction)
	go func(buf *[]byte) {
		defer wg.Done()
		defer pool.Put(buf)
		_, err := io.CopyBuffer(targetIO, clientIO, *buf)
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
		_, err := io.CopyBuffer(clientIO, targetIO, *buf)
		if err == nil {
			if tcpClient, ok := client.(*net.TCPConn); ok {
				tcpClient.CloseWrite()
			}
		} else {
			forceClose()
		}
	}(buf2)

	// Both directions share one idle clock: traffic in either direction keeps
	// the tunnel alive. Recheck activity when the timer fires instead of
	// resetting a timer on every read/write.
	idleTimer := time.NewTimer(idleTimeout)
	defer idleTimer.Stop()
	doneCh := make(chan struct{})
	go func() {
		wg.Wait()
		close(doneCh)
	}()

relayLoop:
	for {
		select {
		case <-doneCh:
			// Both directions completed naturally
			break relayLoop
		case <-done:
			// One direction failed — force-close everything
			client.Close()
			target.Close()
			// Wait briefly for goroutines to finish
			select {
			case <-doneCh:
			case <-time.After(2 * time.Second):
			}
			break relayLoop
		case <-idleTimer.C:
			activityMu.Lock()
			remaining := idleTimeout - time.Since(lastActivity)
			activityMu.Unlock()
			if remaining > 0 {
				idleTimer.Reset(remaining)
				continue
			}
			// Idle timeout — force-close everything
			client.Close()
			target.Close()
			select {
			case <-doneCh:
			case <-time.After(2 * time.Second):
			}
			break relayLoop
		}
	}

	log.Printf("[%s] TCP CONNECT -> %s CLOSED", clientIP, targetAddr)
}
