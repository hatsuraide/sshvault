// Package socks is a minimal SOCKS5 client (RFC 1928, no authentication) used
// as ssh's ProxyCommand: `sshvault proxy <proxy> %h %p`. The target name is
// sent to the proxy unresolved, so DNS goes through it too (Tor, .onion).
package socks

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

var replies = map[byte]string{
	1: "general failure", 2: "connection not allowed", 3: "network unreachable", 4: "host unreachable",
	5: "connection refused", 6: "TTL expired", 7: "command not supported", 8: "address type not supported",
}

// Dial connects to host:port through the SOCKS5 proxy at proxyAddr.
func Dial(proxyAddr, host string, port int) (net.Conn, error) {
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("bad port %d", port)
	}
	conn, err := net.DialTimeout("tcp", proxyAddr, 30*time.Second)
	if err != nil {
		return nil, fmt.Errorf("socks5 proxy %s: %w", proxyAddr, err)
	}
	conn.SetDeadline(time.Now().Add(2 * time.Minute)) // Tor circuits can be slow
	if err := handshake(conn, host, port); err != nil {
		conn.Close()
		return nil, fmt.Errorf("socks5 proxy %s: %w", proxyAddr, err)
	}
	conn.SetDeadline(time.Time{})
	return conn, nil
}

func handshake(conn net.Conn, host string, port int) error {
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil { // version 5, one method: no auth
		return err
	}
	var choice [2]byte
	if _, err := io.ReadFull(conn, choice[:]); err != nil {
		return err
	}
	if choice[0] != 5 {
		return errors.New("not a SOCKS5 proxy")
	}
	if choice[1] != 0 {
		return errors.New("the proxy wants authentication, which is not supported")
	}
	req := []byte{5, 1, 0} // CONNECT
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		req = append(append(req, 1), ip.To4()...)
	} else if ip != nil {
		req = append(append(req, 4), ip.To16()...)
	} else {
		if len(host) == 0 || len(host) > 255 {
			return fmt.Errorf("bad host name %q", host)
		}
		req = append(append(req, 3, byte(len(host))), host...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := conn.Write(req); err != nil {
		return err
	}
	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return err
	}
	if head[1] != 0 {
		if why, ok := replies[head[1]]; ok {
			return fmt.Errorf("%s:%d: %s", host, port, why)
		}
		return fmt.Errorf("%s:%d: error %d", host, port, head[1])
	}
	var skip int // the bound address that follows
	switch head[3] {
	case 1:
		skip = 4
	case 4:
		skip = 16
	case 3:
		var n [1]byte
		if _, err := io.ReadFull(conn, n[:]); err != nil {
			return err
		}
		skip = int(n[0])
	default:
		return errors.New("bad reply from the proxy")
	}
	_, err := io.ReadFull(conn, make([]byte, skip+2))
	return err
}

// Pipe connects through the proxy and copies in to the connection and the
// connection to out until the remote side closes.
func Pipe(proxyAddr, host, port string, in io.Reader, out io.Writer) error {
	n, err := strconv.Atoi(port)
	if err != nil {
		return fmt.Errorf("bad port %q", port)
	}
	conn, err := Dial(proxyAddr, host, n)
	if err != nil {
		return err
	}
	defer conn.Close()
	go func() {
		io.Copy(conn, in)
		if tcp, ok := conn.(*net.TCPConn); ok {
			tcp.CloseWrite()
		}
	}()
	_, err = io.Copy(out, conn)
	return err
}
