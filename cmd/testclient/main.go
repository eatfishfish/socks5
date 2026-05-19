package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

// testConnect tests SOCKS5 TCP CONNECT through the proxy
func testConnect(serverAddr, username, password string) bool {
	fmt.Printf("[TCP] Connecting to %s...\n", serverAddr)

	conn, err := net.DialTimeout("tcp", serverAddr, 5*time.Second)
	if err != nil {
		fmt.Printf("[TCP] FAIL: dial error: %v\n", err)
		return false
	}
	defer conn.Close()

	// Handshake: VER=5, 1 method, method=0x02 (user/pass)
	conn.Write([]byte{0x05, 0x01, 0x02})
	resp := make([]byte, 2)
	io.ReadFull(conn, resp)
	if resp[0] != 0x05 || resp[1] != 0x02 {
		fmt.Printf("[TCP] FAIL: handshake rejected: %x\n", resp)
		return false
	}
	fmt.Printf("[TCP] Handshake OK, method=%x\n", resp[1])

	// Auth
	auth := []byte{0x01, byte(len(username))}
	auth = append(auth, []byte(username)...)
	auth = append(auth, byte(len(password)))
	auth = append(auth, []byte(password)...)
	conn.Write(auth)
	resp = make([]byte, 2)
	io.ReadFull(conn, resp)
	if resp[1] != 0x00 {
		fmt.Printf("[TCP] FAIL: auth rejected: %x\n", resp)
		return false
	}
	fmt.Println("[TCP] Auth OK")

	// CONNECT request to example.com:80
	host := "example.com"
	port := 80
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	req = append(req, []byte(host)...)
	req = append(req, byte(port>>8), byte(port))
	conn.Write(req)

	// Read reply header (4 bytes)
	resp = make([]byte, 4)
	io.ReadFull(conn, resp)
	if resp[1] != 0x00 {
		fmt.Printf("[TCP] FAIL: connect rejected: rep=%d\n", resp[1])
		return false
	}
	// Read BND.ADDR
	readSocksAddr(conn, resp[3])
	fmt.Println("[TCP] CONNECT established")

	// Send HTTP request
	httpReq := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host)
	conn.Write([]byte(httpReq))

	// Read response
	buf := new(bytes.Buffer)
	io.CopyN(buf, conn, 256)
	respStr := buf.String()
	if len(respStr) < 15 || respStr[:4] != "HTTP" {
		fmt.Printf("[TCP] FAIL: unexpected HTTP response: %s...\n", respStr[:min(len(respStr), 60)])
		return false
	}
	fmt.Printf("[TCP] PASS: HTTP response: %s...\n", respStr[:min(len(respStr)-2, 60)])
	return true
}

// testUDP tests SOCKS5 UDP ASSOCIATE
func testUDP(serverAddr, username, password string) bool {
	fmt.Printf("\n[UDP] Connecting to %s...\n", serverAddr)

	tcpConn, err := net.DialTimeout("tcp", serverAddr, 5*time.Second)
	if err != nil {
		fmt.Printf("[UDP] FAIL: dial error: %v\n", err)
		return false
	}
	defer tcpConn.Close()

	// Handshake + Auth (same as TCP test)
	tcpConn.Write([]byte{0x05, 0x01, 0x02})
	resp := make([]byte, 2)
	io.ReadFull(tcpConn, resp)
	if resp[0] != 0x05 || resp[1] != 0x02 {
		fmt.Printf("[UDP] FAIL: handshake rejected\n")
		return false
	}
	fmt.Println("[UDP] Handshake OK")

	auth := buildAuth(username, password)
	tcpConn.Write(auth)
	resp = make([]byte, 2)
	io.ReadFull(tcpConn, resp)
	if resp[1] != 0x00 {
		fmt.Printf("[UDP] FAIL: auth rejected\n")
		return false
	}
	fmt.Println("[UDP] Auth OK")

	// UDP ASSOCIATE request
	req := []byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	tcpConn.Write(req)

	// Read reply
	resp = make([]byte, 4)
	io.ReadFull(tcpConn, resp)
	if resp[1] != 0x00 {
		fmt.Printf("[UDP] FAIL: UDP ASSOCIATE rejected: rep=%d\n", resp[1])
		return false
	}
	relayHost, relayPort := readSocksAddr(tcpConn, resp[3])
	fmt.Printf("[UDP] UDP relay at %s:%d\n", relayHost, relayPort)

	// Create UDP socket
	udpAddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("%s:%d", relayHost, relayPort))
	if err != nil {
		fmt.Printf("[UDP] FAIL: resolve relay: %v\n", err)
		return false
	}

	// Test UDP to Google DNS
	fmt.Println("[UDP] Sending DNS query via relay...")

	// Use local address
	localUDPAddr := &net.UDPAddr{IP: net.IPv4zero, Port: 0}
	udpConn, err := net.DialUDP("udp", localUDPAddr, udpAddr)
	if err != nil {
		fmt.Printf("[UDP] FAIL: dial UDP: %v\n", err)
		return false
	}
	defer udpConn.Close()

	// Build SOCKS5 UDP packet for 8.8.8.8:53
	targetAddr := "8.8.8.8:53"
	udpPkt := buildUDPPacket(targetAddr, []byte{0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x77, 0x77, 0x77, 0x06, 0x67, 0x6f, 0x6f, 0x67, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01, 0x00, 0x01})
	_, err = udpConn.Write(udpPkt)
	if err != nil {
		fmt.Printf("[UDP] FAIL: write packet: %v\n", err)
		return false
	}

	// Read response
	udpConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	respBuf := make([]byte, 4096)
	n, _, err := udpConn.ReadFromUDP(respBuf)
	if err != nil {
		fmt.Printf("[UDP] FAIL: read response: %v\n", err)
		return false
	}

	if n < 10 {
		fmt.Printf("[UDP] FAIL: response too short: %d bytes\n", n)
		return false
	}
	fmt.Printf("[UDP] PASS: received %d bytes (has DNS-like response: %v)\n", n, respBuf[2] == 0x81)
	return true
}

func buildAuth(user, pass string) []byte {
	msg := []byte{0x01, byte(len(user))}
	msg = append(msg, []byte(user)...)
	msg = append(msg, byte(len(pass)))
	msg = append(msg, []byte(pass)...)
	return msg
}

func readSocksAddr(conn net.Conn, atyp byte) (string, int) {
	switch atyp {
	case 0x01:
		buf := make([]byte, 6)
		io.ReadFull(conn, buf)
		return net.IP(buf[:4]).String(), int(binary.BigEndian.Uint16(buf[4:]))
	case 0x03:
		lenBuf := make([]byte, 1)
		io.ReadFull(conn, lenBuf)
		dlen := int(lenBuf[0])
		buf := make([]byte, dlen+2)
		io.ReadFull(conn, buf)
		return string(buf[:dlen]), int(binary.BigEndian.Uint16(buf[dlen:]))
	case 0x04:
		buf := make([]byte, 18)
		io.ReadFull(conn, buf)
		return net.IP(buf[:16]).String(), int(binary.BigEndian.Uint16(buf[16:]))
	}
	return "", 0
}

func buildUDPPacket(targetAddr string, payload []byte) []byte {
	host, portStr, _ := net.SplitHostPort(targetAddr)
	port, _ := net.LookupPort("", portStr)

	pkt := []byte{0x00, 0x00, 0x00} // RSV + FRAG

	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			pkt = append(pkt, 0x01)
			pkt = append(pkt, ip4...)
		} else {
			pkt = append(pkt, 0x04)
			pkt = append(pkt, ip.To16()...)
		}
	} else {
		pkt = append(pkt, 0x03, byte(len(host)))
		pkt = append(pkt, []byte(host)...)
	}
	pkt = append(pkt, byte(port>>8), byte(port))
	pkt = append(pkt, payload...)
	return pkt
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func main() {
	serverAddr := "127.0.0.1:1080"
	username := "test"
	password := "test123"

	if len(os.Args) > 1 {
		serverAddr = os.Args[1]
	}
	if len(os.Args) > 2 {
		username = os.Args[2]
	}
	if len(os.Args) > 3 {
		password = os.Args[3]
	}

	ok := true
	if !testConnect(serverAddr, username, password) {
		ok = false
	}
	if !testUDP(serverAddr, username, password) {
		ok = false
	}

	if ok {
		fmt.Println("\n=== ALL TESTS PASSED ===")
	} else {
		fmt.Println("\n=== SOME TESTS FAILED ===")
		os.Exit(1)
	}
}
