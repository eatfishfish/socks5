package server

import (
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"
)

const maxUDPPacket = 65507 // max safe UDP payload

// UDPHeader represents a parsed SOCKS5 UDP request/response header.
type UDPHeader struct {
	FRAG uint8
	ATYP byte
	Addr string
	Port uint16
	Data []byte
}

// parseUDPPacket parses a SOCKS5 UDP datagram.
// Format: RSV(2) + FRAG(1) + ATYP(1) + DST.ADDR(var) + DST.PORT(2) + DATA(var)
func parseUDPPacket(pkt []byte) (*UDPHeader, error) {
	if len(pkt) < 4 {
		return nil, fmt.Errorf("udp packet too short: %d", len(pkt))
	}
	frag := pkt[2]
	if frag != 0 {
		return nil, fmt.Errorf("fragmentation not supported, FRAG=%d", frag)
	}

	atyp := pkt[3]
	offset := 4
	var addr string
	var port uint16

	switch atyp {
	case 0x01: // IPv4
		if len(pkt) < offset+6 {
			return nil, fmt.Errorf("udp packet too short for IPv4")
		}
		addr = net.IP(pkt[offset : offset+4]).String()
		offset += 4
	case 0x03: // DOMAINNAME
		if len(pkt) < offset+1 {
			return nil, fmt.Errorf("udp packet too short for domain length")
		}
		dlen := int(pkt[offset])
		offset++
		if len(pkt) < offset+dlen+2 {
			return nil, fmt.Errorf("udp packet too short for domain")
		}
		addr = string(pkt[offset : offset+dlen])
		offset += dlen
	case 0x04: // IPv6
		if len(pkt) < offset+18 {
			return nil, fmt.Errorf("udp packet too short for IPv6")
		}
		addr = net.IP(pkt[offset : offset+16]).String()
		offset += 16
	default:
		return nil, fmt.Errorf("unknown ATYP in UDP packet: 0x%02x", atyp)
	}

	port = uint16(pkt[offset])<<8 | uint16(pkt[offset+1])
	offset += 2

	return &UDPHeader{
		FRAG: frag,
		ATYP: atyp,
		Addr: addr,
		Port: port,
		Data: pkt[offset:],
	}, nil
}

// buildUDPPacket builds a SOCKS5 UDP datagram from target address and payload.
func buildUDPPacket(targetAddr string, data []byte) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, err
	}
	port, err := net.LookupPort("udp", portStr)
	if err != nil {
		return nil, err
	}

	// Pre-allocate: 3 (RSV+FRAG) + max addr (1+255+2 for domain) + data
	estLen := 3 + 260 + len(data)
	pkt := make([]byte, 3, estLen) // RSV=0, FRAG=0

	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			pkt = append(pkt, 0x01) // IPv4
			pkt = append(pkt, ip4...)
		} else {
			pkt = append(pkt, 0x04) // IPv6
			pkt = append(pkt, ip.To16()...)
		}
	} else {
		pkt = append(pkt, 0x03, byte(len(host))) // DOMAINNAME
		pkt = append(pkt, host...)
	}

	pkt = append(pkt, byte(port>>8), byte(port))
	pkt = append(pkt, data...)
	return pkt, nil
}

// targetSession tracks a single upstream UDP target connection.
type targetSession struct {
	conn     *net.UDPConn
	lastUsed time.Time
}

// UDPRelay manages SOCKS5 UDP ASSOCIATE relay.
type UDPRelay struct {
	clientConn net.Conn     // TCP control connection
	clientAddr *net.UDPAddr // client's UDP endpoint
	relayConn  *net.UDPConn // local UDP relay socket
	bufSize    int
	done       chan struct{}
	mu         sync.Mutex
	sessions   map[string]*targetSession // target "host:port" -> session
}

// newUDPRelay creates a new UDPRelay bound to the given TCP control connection.
func newUDPRelay(clientConn net.Conn, clientAddr *net.UDPAddr, bufSize int) *UDPRelay {
	return &UDPRelay{
		clientConn: clientConn,
		clientAddr: clientAddr,
		bufSize:    bufSize,
		done:       make(chan struct{}),
		sessions:   make(map[string]*targetSession),
	}
}

// Start begins UDP relay: binds a UDP socket and starts forwarding.
// Returns the local address the relay is listening on.
func (r *UDPRelay) Start() (*net.UDPAddr, error) {
	addr, err := net.ResolveUDPAddr("udp4", "0.0.0.0:0")
	if err != nil {
		return nil, fmt.Errorf("resolve: %w", err)
	}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		return nil, fmt.Errorf("listen udp: %w", err)
	}
	r.relayConn = conn

	localAddr := conn.LocalAddr().(*net.UDPAddr)
	log.Printf("[%s] UDP relay socket bound to %s", r.clientConn.RemoteAddr(), localAddr)

	// Main relay loop: receive packets from client, forward to targets
	go r.relayLoop()

	// Monitor TCP control connection: when it closes, stop the relay
	go func() {
		io.Copy(io.Discard, r.clientConn)
		r.Close()
	}()

	// Session expiration: clear stale sessions every 60 seconds
	go r.expireSessions()

	return localAddr, nil
}

// Close stops the UDP relay and cleans up all resources.
// Safe to call multiple times; second call is a no-op.
func (r *UDPRelay) Close() {
	r.mu.Lock()
	select {
	case <-r.done:
		r.mu.Unlock()
		return
	default:
		close(r.done)
	}

	log.Printf("[%s] UDP relay closed (%d active sessions cleaned up)", r.clientConn.RemoteAddr(), len(r.sessions))

	if r.relayConn != nil {
		r.relayConn.Close()
	}
	for k, s := range r.sessions {
		s.conn.Close()
		delete(r.sessions, k)
	}
	r.mu.Unlock()
}

// expireSessions cleans up target sessions that have been idle for more than
// 2 minutes. Runs in the background via Start.
func (r *UDPRelay) expireSessions() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.done:
			return
		case <-ticker.C:
		}
		r.mu.Lock()
		cutoff := time.Now().Add(-2 * time.Minute)
		for k, s := range r.sessions {
			if s.lastUsed.Before(cutoff) {
				s.conn.Close()
				delete(r.sessions, k)
			}
		}
		r.mu.Unlock()
	}
}

// relayLoop reads UDP packets from the relay socket and forwards them to targets.
func (r *UDPRelay) relayLoop() {
	buf := make([]byte, maxUDPPacket)

	for {
		select {
		case <-r.done:
			return
		default:
		}

		r.relayConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, senderAddr, err := r.relayConn.ReadFromUDP(buf)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				continue
			}
			return
		}

		// If client sent from 0.0.0.0:0 (or unspecified), learn the real address
		r.mu.Lock()
		if r.clientAddr == nil || r.clientAddr.IP.IsUnspecified() || r.clientAddr.Port == 0 {
			r.clientAddr = senderAddr
		}
		r.mu.Unlock()

		// Parse SOCKS5 UDP header
		hdr, err := parseUDPPacket(buf[:n])
		if err != nil {
			log.Printf("[%s] UDP packet parse error from %s: %v", r.clientConn.RemoteAddr(), senderAddr, err)
			continue
		}

		targetKey := net.JoinHostPort(hdr.Addr, fmt.Sprintf("%d", hdr.Port))
		log.Printf("[%s] UDP RELAY %s -> %s (%d bytes)", r.clientConn.RemoteAddr(), senderAddr, targetKey, len(hdr.Data))

		// Forward payload to target and handle response
		r.forwardToTarget(targetKey, hdr.Data, senderAddr)
	}
}

// forwardToTarget sends data to the target and relays the response back.
func (r *UDPRelay) forwardToTarget(targetKey string, data []byte, senderAddr *net.UDPAddr) {
	r.mu.Lock()
	sess, exists := r.sessions[targetKey]
	if !exists {
		// Create a new UDP socket for this target
		raddr, err := net.ResolveUDPAddr("udp", targetKey)
		if err != nil {
			r.mu.Unlock()
			log.Printf("[%s] UDP resolve target %s: %v", r.clientConn.RemoteAddr(), targetKey, err)
			return
		}
		conn, err := net.DialUDP("udp", nil, raddr)
		if err != nil {
			r.mu.Unlock()
			log.Printf("[%s] UDP dial target %s: %v", r.clientConn.RemoteAddr(), targetKey, err)
			return
		}
		// Enable bigger buffers
		conn.SetReadBuffer(r.bufSize)
		conn.SetWriteBuffer(r.bufSize)

		sess = &targetSession{conn: conn, lastUsed: time.Now()}
		r.sessions[targetKey] = sess
		r.mu.Unlock()

		// Start reading responses for this target
		go r.responseReader(targetKey, sess, raddr)
	} else {
		sess.lastUsed = time.Now()
		r.mu.Unlock()
	}

	// Send data to target
	if _, err := sess.conn.Write(data); err != nil {
		log.Printf("[%s] UDP write to target %s: %v", r.clientConn.RemoteAddr(), targetKey, err)
		r.removeSession(targetKey)
	}
}

// responseReader reads UDP responses from a target and sends them back to the client.
func (r *UDPRelay) responseReader(targetKey string, sess *targetSession, raddr *net.UDPAddr) {
	buf := make([]byte, maxUDPPacket)

	for {
		select {
		case <-r.done:
			return
		default:
		}

		sess.conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		n, err := sess.conn.Read(buf)
		if err != nil {
			r.removeSession(targetKey)
			return
		}

		// Wrap response with SOCKS5 UDP header
		wrapped, err := buildUDPPacket(targetKey, buf[:n])
		if err != nil {
			log.Printf("[%s] UDP build response packet for %s: %v", r.clientConn.RemoteAddr(), targetKey, err)
			continue
		}

		// Send back to client
		r.mu.Lock()
		clientAddr := r.clientAddr
		r.mu.Unlock()

		if clientAddr == nil {
			continue
		}

		if _, err := r.relayConn.WriteToUDP(wrapped, clientAddr); err != nil {
			log.Printf("[%s] UDP write to client %s: %v", r.clientConn.RemoteAddr(), clientAddr, err)
			return
		}
	}
}

// removeSession removes a target session and closes its socket.
// Safe to call after Close since sessions map may be nil.
func (r *UDPRelay) removeSession(targetKey string) {
	r.mu.Lock()
	if sess, ok := r.sessions[targetKey]; ok {
		sess.conn.Close()
		delete(r.sessions, targetKey)
	}
	r.mu.Unlock()
}
