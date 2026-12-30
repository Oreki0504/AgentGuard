package networkgateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/audit"
	"github.com/Oreki0504/AgentGuard/internal/duplex"
)

const (
	headerBytes    = 16 << 10
	directionBytes = 4 << 20
	setupTimeout   = 10 * time.Second
	idleTimeout    = 20 * time.Second
)

var errLimit = errors.New("proxy byte limit")

// One request per connection. Read a strictly bounded head separately to
// retain the original Host field (ReadRequest replaces it for absolute URIs).
func readRequest(br *bufio.Reader) (*http.Request, destination, string) {
	bad := func() (*http.Request, destination, string) { return nil, destination{}, "invalid_request" }
	var head bytes.Buffer
	var host string
	for {
		line, err := br.ReadSlice('\n')
		if err != nil || head.Len()+len(line) > headerBytes || !bytes.HasSuffix(line, []byte("\r\n")) {
			return bad()
		}
		if len(line) == 2 {
			head.Write(line)
			break
		}
		if line[0] == ' ' || line[0] == '\t' {
			return bad()
		}
		if head.Len() != 0 {
			key, val, ok := strings.Cut(string(line[:len(line)-2]), ":")
			if !ok || key != strings.TrimSpace(key) {
				return bad()
			}
			switch strings.ToLower(key) {
			case "host":
				if host != "" || strings.TrimSpace(val) == "" {
					return bad()
				}
				host = strings.TrimSpace(val)
			case "transfer-encoding", "upgrade", "expect", "trailer":
				return bad()
			}
		}
		head.Write(line)
	}
	req, err := http.ReadRequest(bufio.NewReader(&head))
	if err != nil || req.ProtoMajor != 1 || req.ProtoMinor > 1 || req.URL.User != nil || req.URL.Opaque != "" ||
		req.ContentLength < 0 || req.ContentLength > directionBytes || len(req.TransferEncoding) != 0 ||
		strings.Contains(req.RequestURI, "#") {
		return bad()
	}
	port := uint16(80)
	if req.Method == http.MethodConnect {
		port = 0
		if req.RequestURI != req.URL.Host || req.ContentLength != 0 {
			return bad()
		}
	} else if !strings.HasPrefix(req.RequestURI, "http://") || req.URL.Scheme != "http" {
		return bad()
	}
	d, ok := authority(req.URL.Host, port)
	h, hostOK := authority(host, port)
	if !ok || !hostOK || d != h {
		return bad()
	}
	if req.ContentLength > 0 {
		req.Body = io.NopCloser(io.LimitReader(br, req.ContentLength))
	} else {
		req.Body = http.NoBody
	}
	req.Host, req.URL.Host = d.address(), d.address()
	req.RequestURI = ""
	stripHopHeaders(req.Header)
	req.Close = true
	return req, d, ""
}

func stripHopHeaders(h http.Header) {
	for _, v := range h.Values("Connection") {
		for _, name := range strings.Split(v, ",") {
			h.Del(strings.TrimSpace(name))
		}
	}
	for _, name := range []string{"Connection", "Proxy-Connection", "Proxy-Authorization", "Proxy-Authenticate", "Keep-Alive", "Te", "Trailer", "Upgrade", "Transfer-Encoding"} {
		h.Del(name)
	}
}

// Each side of a connection has one reader and one writer. Refresh the full
// deadline on activity from either direction. Never forward a byte over limit.
type bounded struct {
	net.Conn
	peer          net.Conn
	read, written atomic.Int64
}

func (c *bounded) active() {
	until := time.Now().Add(idleTimeout)
	c.SetDeadline(until)
	c.peer.SetDeadline(until)
}

func (c *bounded) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	read := c.read.Load()
	if read >= directionBytes {
		// Exactly at the limit a clean EOF must still half-close the tunnel.
		// Probe one byte under the existing deadline, never forward or count it.
		var extra [1]byte
		n, err := c.Conn.Read(extra[:])
		if n > 0 {
			return 0, errLimit
		}
		return 0, err
	}
	n, err := c.Conn.Read(p[:min(len(p), int(directionBytes-read))])
	c.read.Add(int64(n))
	if n > 0 {
		c.active()
	}
	return n, err
}

func (c *bounded) Write(p []byte) (int, error) {
	if int64(len(p)) > directionBytes-c.written.Load() {
		return 0, errLimit
	}
	n, err := c.Conn.Write(p)
	c.written.Add(int64(n))
	if n > 0 {
		c.active()
	}
	return n, err
}

func (c *bounded) CloseWrite() error { return duplex.CloseWrite(c.Conn) }

func tunnel(client net.Conn, br *bufio.Reader, up net.Conn) error {
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return err
	}
	// Include bytes buffered behind the CONNECT header, such as a TLS hello.
	// serve closes both sockets on cancellation, including during the handshake.
	return duplex.Relay(client, br, up, nil)
}

func forward(ctx context.Context, req *http.Request, client, up net.Conn) error {
	// Use one prevalidated connection. No environment proxy, redirects,
	// connection reuse or DNS fallback is available to this transport.
	var used atomic.Bool
	tr := &http.Transport{
		DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: headerBytes, ResponseHeaderTimeout: idleTimeout,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			if used.Swap(true) {
				return nil, errors.New("proxy redial denied")
			}
			return up, nil
		},
	}
	defer tr.CloseIdleConnections()
	resp, err := tr.RoundTrip(req.WithContext(ctx))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusSwitchingProtocols {
		return errors.New("upgrade denied")
	}
	stripHopHeaders(resp.Header)
	resp.Close = true
	resp.Header.Set("Connection", "close")
	return resp.Write(client)
}

func (g *Gateway) serve(ctx context.Context, workload string, conn net.Conn) {
	start := time.Now()
	e := audit.Event{Type: "network_connection", Gateway: "network", TaskID: g.task, SubjectID: g.subject, WorkloadID: workload,
		ConnectionID: "net-" + rand.Text(), PolicyVersion: "1", Decision: "DENY", Outcome: "not_connected"}
	var upstream *bounded
	defer func() {
		if upstream != nil {
			e.BytesIn, e.BytesOut = upstream.read.Load(), upstream.written.Load()
		}
		e.Time, e.Duration = time.Now().UTC(), time.Since(start)
		g.audit.Record(e)
	}()
	setup, cancel := context.WithTimeout(ctx, setupTimeout)
	defer cancel()
	deadline, _ := setup.Deadline()
	conn.SetDeadline(deadline)
	br := bufio.NewReaderSize(conn, headerBytes)
	req, d, reason := readRequest(br)
	if reason != "" {
		e.Reason = reason
		reject(conn)
		return
	}
	// Never audit arbitrary request lines or potential secrets embedded in a
	// denied DNS label. Approved policy entries are already host-known.
	e.Port = d.port
	if g.allowed[d] {
		e.Destination = d.host
	}
	ip, reason := g.resolve(setup, d)
	if reason != "" {
		e.Reason = reason
		reject(conn)
		return
	}
	e.Address = ip.String()
	if setup.Err() != nil {
		e.Reason = "setup_timeout"
		reject(conn)
		return
	}
	dst, err := g.dial(setup, "tcp", netip.AddrPortFrom(ip, d.port).String())
	if err != nil {
		e.Reason = "dial_failed"
		reject(conn)
		return
	}
	defer dst.Close()
	stop := context.AfterFunc(ctx, func() { dst.Close(); conn.Close() })
	defer stop()
	if setup.Err() != nil {
		e.Reason = "setup_timeout"
		return
	}
	e.Decision, e.Reason, e.Outcome = "ALLOW", "destination_allowed", "completed"
	deadline = time.Now().Add(idleTimeout)
	conn.SetDeadline(deadline)
	dst.SetDeadline(deadline)
	upstream = &bounded{Conn: dst, peer: conn}
	if req.Method == http.MethodConnect {
		err = tunnel(conn, br, upstream)
	} else {
		err = forward(ctx, req, conn, upstream)
	}
	switch {
	case ctx.Err() != nil:
		e.Outcome = "canceled"
	case errors.Is(err, errLimit):
		e.Outcome = "byte_limit"
	case err != nil:
		e.Outcome = "transfer_failed"
	}
}

func reject(c net.Conn) {
	io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
}
