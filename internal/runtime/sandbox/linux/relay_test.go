package linux

import (
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"
)

// A single activation on a private stream is enough to exercise the same
// forwarding loops as the real loopback listener. net.Pipe has no buffers.
type relayListener struct{ client net.Conn }

func (l relayListener) Accept() (net.Conn, error) { return l.client, nil }
func (relayListener) Close() error                { return nil }
func (relayListener) Addr() net.Addr              { return nil }

func TestRelayHalfClose(t *testing.T) {
	for _, first := range []string{"guest", "host"} {
		t.Run(first, func(t *testing.T) {
			hostListener, err := net.Listen("unix", filepath.Join(t.TempDir(), "host.sock"))
			if err != nil {
				t.Fatal(err)
			}
			defer hostListener.Close()
			stream, err := net.Dial("unix", hostListener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			host, err := hostListener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer host.Close()
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			r := loopbackRelay{listener: listener, streams: []net.Conn{stream}}
			r.start()
			defer r.close()
			guest, err := net.Dial("tcp4", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer guest.Close()
			until := time.Now().Add(4 * time.Second)
			host.SetDeadline(until)
			guest.SetDeadline(until)
			var marker [1]byte
			if _, err := io.ReadFull(host, marker[:]); err != nil || marker[0] != ProxyActivate {
				t.Fatal("missing activation", err)
			}
			send := func(src, dst net.Conn, msg string) {
				t.Helper()
				if _, err := io.WriteString(src, msg); err != nil {
					t.Fatal(err)
				}
				if err := src.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
					t.Fatal(err)
				}
				if data, err := io.ReadAll(dst); err != nil || string(data) != msg {
					t.Fatalf("want %q followed by EOF, got %q, %v", msg, data, err)
				}
			}
			if first == "host" {
				host, guest = guest, host
			}
			send(guest, host, "ping")
			send(host, guest, "pong")
		})
	}
}

func TestRelayShutdownWithStalledClient(t *testing.T) {
	local, guest := net.Pipe()
	defer guest.Close()
	stream, host := net.Pipe()
	defer host.Close()
	host.SetDeadline(time.Now().Add(5 * time.Second))
	relay := loopbackRelay{listener: relayListener{local}, streams: []net.Conn{stream}}
	relay.start()
	var marker [1]byte
	if _, err := io.ReadFull(host, marker[:]); err != nil || marker[0] != ProxyActivate {
		t.Fatal("missing connection activation", err)
	}
	// A write returning here means the host-to-client loop read the byte.
	// The client neither reads that byte nor sends a request in response.
	if _, err := host.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	go func() { relay.close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("relay failed to drain a stalled client")
	}
	for _, peer := range []net.Conn{host, guest} {
		if _, err := peer.Read(marker[:]); err == nil {
			t.Error("connection survived relay close")
		}
	}
}
