package networkgateway

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/Oreki0504/AgentGuard/internal/audit"
)

func TestPolicyAndDNS(t *testing.T) {
	for _, name := range []string{"*", "*.example.net:80", "https://example.net:443", "user@example.net:443", "a.:1", "example.net:00080",
		"example.net:0", "example.net:65536", "example.net:+80", "example.net:8080 ", ".example.com:80", "ex..ample:1", "test.com.:443",
		"localhost:80", "user.local:80", "0x7f.0.0.1:80", "127.1:80", "[::1]:443", "1.1.1.1:80", "2130706433:80", "ex%61mple.net:80", "tK.net:80", "-bad.test:80"} {
		if _, ok := authority(name, 0); ok {
			t.Errorf("ambiguous authority %q", name)
		}
	}
	if d, ok := authority("TeST.Example:443", 0); !ok || d.address() != "test.example:443" {
		t.Fatal(d)
	}
	for _, invalid := range [][]string{nil, {"example.org"}, {"example.org:443", "EXAMPLE.ORG:443"}, {"*:80"}} {
		if _, err := New("job", "subject", invalid, audit.DiscardSink{}); err == nil {
			t.Error("accepted", invalid)
		}
	}
	g, err := New("job", "subject", []string{"test.example:443"}, audit.DiscardSink{})
	if err != nil {
		t.Fatal(err)
	}
	d := destination{"test.example", 443}
	lookups := 0
	g.lookup = func(context.Context, string) ([]netip.Addr, error) { lookups++; return nil, errors.New("failure") }
	if _, why := g.resolve(t.Context(), destination{"test.example", 80}); why != "not_allowed" || lookups != 0 {
		t.Fatal(why)
	}
	if _, why := g.resolve(t.Context(), d); why != "dns_failed" {
		t.Fatal(why)
	}
	local := netip.MustParseAddr("93.184.216.34")
	g.local = func() ([]netip.Addr, error) { return []netip.Addr{local}, nil }
	good := netip.MustParseAddr("1.1.1.1")
	for _, ip := range []string{"0.0.0.0", "10.5.2.1", "127.0.0.1", "169.254.169.254", "100.100.100.200", "168.63.129.16",
		"192.0.0.10", "198.18.0.1", "192.168.1.3", "172.31.1.2", "203.0.113.2", "224.1.2.3", "255.255.255.255", local.String(),
		"::", "::1", "::ffff:127.0.0.1", "fc00::1", "fe80::1", "fe80::1%lo", "2001:db8::1", "2002::1", "64:ff9b::1", "3fff::1", "ff00::1"} {
		g.lookup = func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{good, netip.MustParseAddr(ip)}, nil
		}
		if _, why := g.resolve(t.Context(), d); why != "unsafe_address" {
			t.Error("unsafe mixed answer", ip, why)
		}
	}
	for _, s := range []string{"8.8.8.8", "::ffff:8.8.8.8", "2606:4700:4700::1111"} {
		ip := netip.MustParseAddr(s)
		g.lookup = func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{ip}, nil }
		if a, why := g.resolve(t.Context(), d); why != "" || a != ip.Unmap() {
			t.Fatal("valid address rejected", s, why)
		}
	}
	g.local = func() ([]netip.Addr, error) { return nil, errors.New("unavailable") }
	if _, why := g.resolve(t.Context(), d); why != "host_check_failed" {
		t.Fatal(why)
	}
}

func TestMalformedAndUnapprovedNeverDial(t *testing.T) {
	for _, head := range []string{
		"GET / HTTP/1.1\r\nHost: example.com",
		"GET http://example.com/ HTTP/1.1\r\nHost: other.com",
		"GET http://user@example.com/ HTTP/1.1\r\nHost: example.com",
		"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nHost: example.com",
		"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked",
		"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket",
		"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4194305",
		"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nX: " + strings.Repeat("a", headerBytes),
		"CONNECT user@example.com:443 HTTP/1.1\r\nHost: example.com:443",
		"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nContent-Length: 1",
		"CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80",
		"CONNECT [::1]:80 HTTP/1.1\r\nHost: [::1]:80",
		"CONNECT example.com HTTP/1.1\r\nHost: example.com",
	} {
		if _, _, reason := readRequest(bufio.NewReaderSize(strings.NewReader(head+"\r\n\r\n"), headerBytes)); reason == "" {
			t.Errorf("accepted %.80q", head)
		}
	}
}

func TestByteCaps(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	c := &bounded{Conn: a, peer: b}
	c.written.Store(directionBytes - 1)
	c.read.Store(directionBytes - 1)
	go func() {
		b.Write([]byte("x"))
		b.Read(make([]byte, 1))
		b.Write([]byte("y"))
	}()
	if _, err := c.Read(make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Read(make([]byte, 1)); n != 0 || !errors.Is(err, errLimit) || c.read.Load() != directionBytes {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("x")); !errors.Is(err, errLimit) {
		t.Fatal(err)
	}
}
