package socks

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
)

// fakeProxy accepts one SOCKS5 CONNECT, records the requested target and
// echoes what it receives (upper-cased) when reply is 0.
func fakeProxy(t *testing.T, reply byte) (addr string, target chan string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	target = make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		hello := make([]byte, 3)
		io.ReadFull(conn, hello)
		conn.Write([]byte{5, 0})
		head := make([]byte, 4)
		io.ReadFull(conn, head)
		var host string
		switch head[3] {
		case 1:
			ip := make([]byte, 4)
			io.ReadFull(conn, ip)
			host = net.IP(ip).String()
		case 3:
			n := make([]byte, 1)
			io.ReadFull(conn, n)
			name := make([]byte, n[0])
			io.ReadFull(conn, name)
			host = string(name)
		}
		p := make([]byte, 2)
		io.ReadFull(conn, p)
		target <- net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(p))))
		conn.Write([]byte{5, reply, 0, 1, 0, 0, 0, 0, 0, 0})
		if reply != 0 {
			return
		}
		data, _ := io.ReadAll(conn)
		conn.Write(bytes.ToUpper(data))
	}()
	return ln.Addr().String(), target
}

func TestPipeSendsTheNameToTheProxy(t *testing.T) {
	addr, target := fakeProxy(t, 0)
	var out bytes.Buffer
	if err := Pipe(addr, "abcdef.onion", "22", strings.NewReader("ssh-2.0"), &out); err != nil {
		t.Fatal(err)
	}
	if got := <-target; got != "abcdef.onion:22" {
		t.Fatalf("target %q", got)
	}
	if out.String() != "SSH-2.0" {
		t.Fatalf("out %q", out.String())
	}
}

func TestDialReportsTheProxyError(t *testing.T) {
	addr, target := fakeProxy(t, 5)
	_, err := Dial(addr, "10.0.0.1", 2222)
	if err == nil || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("err %v", err)
	}
	if got := <-target; got != "10.0.0.1:2222" {
		t.Fatalf("target %q", got)
	}
}
