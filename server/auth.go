package server

import (
	"fmt"
	"io"
	"net"
)

// SOCKS5 authentication method constants.
const (
	MethodNoAuth       = 0x00
	MethodGSSAPI       = 0x01
	MethodUserPass     = 0x02
	MethodNoAcceptable = 0xFF
)

// doAuth performs SOCKS5 username/password authentication (RFC 1929).
// Uses a single buffer to minimize memory allocations.
func doAuth(conn net.Conn, expectedUser, expectedPass string) error {
	// Read version + username length (2 bytes)
	buf := make([]byte, 257)
	if _, err := io.ReadFull(conn, buf[:2]); err != nil {
		return fmt.Errorf("read auth header: %w", err)
	}

	ver := buf[0]
	ulen := int(buf[1])

	if ver != 0x01 {
		return fmt.Errorf("unsupported auth subnegotiation version: %d", ver)
	}
	if ulen < 1 || ulen > 255 {
		return fmt.Errorf("invalid username length: %d", ulen)
	}

	// Read username + password length + password in one batch
	totalLen := ulen + 1 + 255 // ulen (user) + 1 (plen) + up to 255 (pass)
	if totalLen > len(buf) {
		totalLen = len(buf)
	}
	needLen := ulen + 1 // user + plen
	if _, err := io.ReadFull(conn, buf[:needLen]); err != nil {
		return fmt.Errorf("read credentials: %w", err)
	}

	user := string(buf[:ulen])
	plen := int(buf[ulen])

	if plen < 1 || plen > 255 {
		return fmt.Errorf("invalid password length: %d", plen)
	}

	if _, err := io.ReadFull(conn, buf[:plen]); err != nil {
		return fmt.Errorf("read password: %w", err)
	}
	pass := string(buf[:plen])

	// Verify
	status := byte(0xFF)
	if user == expectedUser && pass == expectedPass {
		status = 0x00
	}

	if _, err := conn.Write([]byte{0x01, status}); err != nil {
		return fmt.Errorf("write auth response: %w", err)
	}

	if status != 0x00 {
		return fmt.Errorf("authentication failed for user %q", user)
	}

	return nil
}

// negotiateMethod performs the SOCKS5 method negotiation.
// It forces the client to use username/password authentication.
func negotiateMethod(conn net.Conn) error {
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return fmt.Errorf("read handshake: %w", err)
	}

	ver := buf[0]
	nmethods := int(buf[1])

	if ver != 0x05 {
		return fmt.Errorf("unsupported SOCKS version: %d, expected 5", ver)
	}
	if nmethods < 1 || nmethods > 255 {
		return fmt.Errorf("invalid nmethods: %d", nmethods)
	}

	// Read method list into reusable buffer
	methods := make([]byte, nmethods)
	if _, err := io.ReadFull(conn, methods); err != nil {
		return fmt.Errorf("read methods: %w", err)
	}

	// Check if client supports username/password auth
	for _, m := range methods {
		if m == MethodUserPass {
			_, err := conn.Write([]byte{0x05, MethodUserPass})
			return err
		}
	}

	conn.Write([]byte{0x05, MethodNoAcceptable})
	return fmt.Errorf("client does not support username/password auth")
}
