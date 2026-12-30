package networkgateway

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/audit"
	"github.com/Oreki0504/AgentGuard/internal/runtime/sandbox/linux"
)

func mockGateway(t *testing.T, job string) (*Gateway, chan audit.Event) {
	t.Helper()
	events := make(chan audit.Event, 64)
	g, err := New(job, "owner", []string{"example.com:80", "example.com:443"}, audit.SinkFunc(func(e audit.Event) { events <- e }))
	if err != nil {
		t.Fatal(err)
	}
	g.lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		if host != "example.com" {
			t.Error("DNS before authorization")
		}
		return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
	}
	g.local = func() ([]netip.Addr, error) { return nil, nil }
	g.dial = func(context.Context, string, string) (net.Conn, error) {
		t.Error("unexpected dial")
		return nil, net.ErrClosed
	}
	return g, events
}

func startEndpoint(t *testing.T, g *Gateway, id string) *Endpoint {
	t.Helper()
	e, err := g.Open(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := e.Close(); err != nil {
			t.Error(err)
		}
		if _, err := os.Stat(e.name); !os.IsNotExist(err) {
			t.Error("socket retained")
		}
	})
	return e
}
func activate(t *testing.T, e *Endpoint, request string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("unix", e.name, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, string([]byte{linux.ProxyActivate})+request); err != nil {
		t.Fatal(err)
	}
	return conn
}
func nextEvent(t *testing.T, events chan audit.Event) audit.Event {
	t.Helper()
	select {
	case e := <-events:
		b, _ := json.Marshal(e)
		if e.ConnectionID == "" || e.PolicyVersion == "" || e.Duration <= 0 || e.SubjectID != "owner" || strings.Contains(string(b), "secret") {
			t.Error("invalid audit", e)
		}
		return e
	case <-time.After(3 * time.Second):
		t.Fatal("missing event")
		return audit.Event{}
	}
}

func TestWorkloadConnectionLimit(t *testing.T) {
	g, events := mockGateway(t, "job")
	empty := &Gateway{}
	if _, err := empty.Open(t.Context(), "work"); err == nil || empty.BoundTo("", "") {
		t.Fatal("accepted empty network policy")
	}
	if !g.BoundTo("owner", "job") || g.BoundTo("other", "job") || g.BoundTo("owner", "other") {
		t.Fatal("network policy identity mismatch")
	}
	e := startEndpoint(t, g, "bounded")
	seen := make(map[string]bool)
	for range linux.ProxyConnections {
		c := activate(t, e, "CONNECT denied.example:443 HTTP/1.1\r\nHost: denied.example:443\r\n\r\n")
		data, err := io.ReadAll(c)
		c.Close()
		if err != nil || !strings.Contains(string(data), "403 Forbidden") {
			t.Fatal("missing denial", err)
		}
		event := nextEvent(t, events)
		if seen[event.ConnectionID] || event.WorkloadID != "bounded" || event.Decision != "DENY" ||
			event.Destination != "" || event.Port != 443 {
			t.Fatal("unexpected slot audit", event)
		}
		seen[event.ConnectionID] = true
	}
	// All assigned connections have closed. The listener must also be gone.
	e.wg.Wait()
	if c, err := net.DialTimeout("unix", e.name, time.Second); err == nil {
		c.Close()
		t.Fatal("accepted a connection beyond the workload limit")
	}
}

func TestOneHTTPRequestPerConnectionAndRedirect(t *testing.T) {
	g, events := mockGateway(t, "job")
	var dials atomic.Int32
	g.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "1.1.1.1:80" || network != "tcp" {
			t.Error("dial did not use checked address")
		}
		dials.Add(1)
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			b.SetDeadline(time.Now().Add(2 * time.Second))
			br := bufio.NewReader(b)
			req, err := http.ReadRequest(br)
			if err != nil {
				t.Error(err)
				return
			}
			if req.Host != "example.com:80" || req.RequestURI != "/secret?key=secret" || req.Header.Get("Proxy-Authorization") != "" || req.Header.Get("X-Ignore") != "" || !req.Close {
				t.Error("incorrect upstream request")
			}
			data, _ := io.ReadAll(req.Body)
			if string(data) != "data" || br.Buffered() != 0 {
				t.Error("incorrect body or smuggled second request")
			}
			io.WriteString(b, "HTTP/1.1 302 Found\r\nLocation: http://denied.example/\r\nContent-Length: 0\r\n\r\n")
		}()
		return a, nil
	}
	e := startEndpoint(t, g, "w1")
	unapproved := "GET http://denied.example/ HTTP/1.1\r\nHost: denied.example\r\n\r\n"
	req := "POST http://EXAMPLE.COM/secret?key=secret HTTP/1.1\r\nHost: Example.com\r\nConnection: X-Ignore\r\nX-Ignore: secret\r\nProxy-Authorization: secret\r\nContent-Length: 4\r\n\r\ndata"
	conn := activate(t, e, req+unapproved)
	raw, err := io.ReadAll(conn)
	if err != nil || !strings.Contains(string(raw), "302 Found") || !strings.Contains(string(raw), "denied.example") {
		t.Fatalf("redirect %q %v", raw, err)
	}
	ev := nextEvent(t, events)
	if ev.Decision != "ALLOW" || ev.Address != "1.1.1.1" || ev.Port != 80 || ev.BytesIn == 0 || ev.BytesOut == 0 || ev.Outcome != "completed" {
		t.Fatal(ev)
	}
	conn = activate(t, e, unapproved)
	raw, _ = io.ReadAll(conn)
	if !strings.Contains(string(raw), "403 Forbidden") || dials.Load() != 1 {
		t.Fatal("denied request was sent")
	}
	if ev := nextEvent(t, events); ev.Decision != "DENY" || ev.Reason != "not_allowed" || ev.BytesOut != 0 {
		t.Fatal(ev)
	}
}

func tcpPair(t *testing.T) (net.Conn, *net.TCPConn) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	up, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { up.Close() })
	server, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	server.SetDeadline(time.Now().Add(4 * time.Second))
	return up, server.(*net.TCPConn)
}

func TestConnectByteLimit(t *testing.T) {
	for _, size := range []int{directionBytes, directionBytes + 1} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			up, server := tcpPair(t)
			g, events := mockGateway(t, "job")
			g.dial = func(context.Context, string, string) (net.Conn, error) { return up, nil }
			e := startEndpoint(t, g, "work")
			c := activate(t, e, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
			br := bufio.NewReader(c)
			if resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"}); err != nil || resp.StatusCode != 200 {
				t.Fatal("CONNECT failed", err)
			}
			sent := make(chan error, 1)
			go func() {
				_, err := server.Write(make([]byte, size))
				if err == nil && size == directionBytes {
					err = server.CloseWrite()
				}
				sent <- err
			}()
			if n, err := io.Copy(io.Discard, br); n != directionBytes || err != nil {
				t.Fatalf("forwarded %d bytes: %v", n, err)
			}
			if err := <-sent; err != nil {
				t.Fatal(err)
			}
			outcome, out := "byte_limit", int64(0)
			if size == directionBytes {
				// Upstream EOF at the inclusive limit must leave the return path open.
				if _, err := io.WriteString(c, "ack"); err != nil {
					t.Fatal(err)
				}
				if err := c.(*net.UnixConn).CloseWrite(); err != nil {
					t.Fatal(err)
				}
				if b, err := io.ReadAll(server); string(b) != "ack" || err != nil {
					t.Fatal("lost reverse traffic", err)
				}
				outcome, out = "completed", 3
			}
			if ev := nextEvent(t, events); ev.Outcome != outcome || ev.BytesIn != directionBytes || ev.BytesOut != out {
				t.Fatal("wrong byte limit audit", ev)
			}
		})
	}
}

func TestConnectHalfClose(t *testing.T) {
	for _, scenario := range []string{"reply", "timeout", "shutdown"} {
		t.Run(scenario, func(t *testing.T) {
			up, server := tcpPair(t)
			g, events := mockGateway(t, "job")
			g.dial = func(context.Context, string, string) (net.Conn, error) { return up, nil }
			e := startEndpoint(t, g, "work")
			// The client pipelines its payload, then waits for a reply after EOF.
			c := activate(t, e, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\nping")
			if err := c.(*net.UnixConn).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			br := bufio.NewReader(c)
			if resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"}); err != nil || resp.StatusCode != 200 {
				t.Fatal("CONNECT failed", err)
			}
			if data, err := io.ReadAll(server); err != nil || string(data) != "ping" {
				t.Fatalf("missing request or EOF: %q, %v", data, err)
			}
			var reply, outcome string
			switch scenario {
			case "reply":
				reply, outcome = "pong", "completed"
				if _, err := io.WriteString(server, reply); err != nil {
					t.Fatal(err)
				}
				if err := server.CloseWrite(); err != nil {
					t.Fatal(err)
				}
			case "timeout":
				outcome = "transfer_failed"
				if err := up.SetReadDeadline(time.Now()); err != nil {
					t.Fatal(err)
				}
			case "shutdown":
				outcome = "canceled"
				if err := e.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if data, err := io.ReadAll(br); err != nil || string(data) != reply {
				t.Fatalf("want %q followed by EOF, got %q, %v", reply, data, err)
			}
			if ev := nextEvent(t, events); ev.Outcome != outcome || ev.BytesIn != int64(len(reply)) || ev.BytesOut != 4 {
				t.Fatal("wrong tunnel audit", ev)
			}
		})
	}
}

func TestConnectTLSOverPrivateSocket(t *testing.T) {
	g, events := mockGateway(t, "job")
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "test payload") }))
	defer server.Close()
	g.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "1.1.1.1:443" {
			t.Error("unvalidated dial")
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
	}
	e := startEndpoint(t, g, "workload")
	c := activate(t, e, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	response, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "CONNECT"})
	if err != nil || response.StatusCode != 200 {
		t.Fatalf("CONNECT failed %v %v", err, response)
	}
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client := tls.Client(c, &tls.Config{ServerName: "example.com", RootCAs: roots})
	defer client.Close()
	if err := client.HandshakeContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	io.WriteString(client, "GET /secret HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || string(body) != "test payload" {
		t.Fatal(string(body), err)
	}
	client.Close()
	ev := nextEvent(t, events)
	if ev.Decision != "ALLOW" || ev.Port != 443 || ev.Destination != "example.com" || ev.BytesIn == 0 || ev.BytesOut == 0 {
		t.Fatal(ev)
	}
}

func TestFreshEndpointsConcurrentIdentityAndShutdown(t *testing.T) {
	var paths sync.Map
	for _, id := range []string{"a", "b"} {
		t.Run(id, func(t *testing.T) {
			t.Parallel()
			g, events := mockGateway(t, id)
			ready := make(chan net.Conn, 1)
			g.dial = func(context.Context, string, string) (net.Conn, error) { a, b := net.Pipe(); ready <- b; return a, nil }
			e := startEndpoint(t, g, "work-"+id)
			if _, seen := paths.LoadOrStore(e.name, true); seen {
				t.Fatal("shared socket")
			}
			c := activate(t, e, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nX-Task: secret\r\n\r\nhello")
			response, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "CONNECT"})
			if err != nil || response.StatusCode != 200 {
				t.Fatal("CONNECT failed", err)
			}
			b := <-ready
			defer b.Close()
			b.SetDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 5)
			if _, err := io.ReadFull(b, buf); err != nil || string(buf) != "hello" {
				t.Fatal("lost pipelined bytes", err)
			}
			if err := e.Close(); err != nil {
				t.Fatal(err)
			}
			for _, peer := range []net.Conn{b, c} {
				if _, err := peer.Read(buf); err == nil {
					t.Fatal("surviving connection")
				}
			}
			ev := nextEvent(t, events)
			if ev.TaskID != id || ev.WorkloadID != "work-"+id || ev.Outcome != "canceled" {
				t.Fatal(ev)
			}
		})
	}
}
