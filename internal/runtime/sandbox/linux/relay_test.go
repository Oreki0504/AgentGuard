package linux

import (
	"io"
	"net"
	"testing"
	"time"
)

// A single activation on a private stream is enough to exercise the same
// forwarding loops as the real loopback listener. net.Pipe has no buffers.
type relayListener struct{ client net.Conn }

func (l relayListener) Accept() (net.Conn, error) { return l.client, nil }
func (relayListener) Close() error                { return nil }
func (relayListener) Addr() net.Addr              { return nil }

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
