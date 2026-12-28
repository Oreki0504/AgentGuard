package duplex

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

type halfClosed struct {
	net.Conn
	eof chan struct{}
}

func (c halfClosed) CloseWrite() error {
	close(c.eof)
	return nil
}

func TestRelayInterruptsPendingReply(t *testing.T) {
	for _, test := range []struct {
		name string
		want error
	}{
		{"shutdown_after_eof", context.Canceled},
		{"unsupported_half_close", errors.ErrUnsupported},
	} {
		t.Run(test.name, func(t *testing.T) {
			client, guest := net.Pipe()
			upstream, server := net.Pipe()
			defer guest.Close()
			defer server.Close()
			stop, eof := make(chan struct{}), make(chan struct{})
			if test.want == context.Canceled {
				upstream = halfClosed{upstream, eof}
			}
			done := make(chan error, 1)
			go func() {
				done <- Relay(client, io.LimitReader(client, 0), upstream, stop)
			}()
			if test.want == context.Canceled {
				select {
				case <-eof:
					close(stop)
				case <-time.After(time.Second):
					t.Fatal("missing write half-close")
				}
			}
			select {
			case err := <-done:
				if !errors.Is(err, test.want) {
					t.Fatalf("want %v, got %v", test.want, err)
				}
			case <-time.After(time.Second):
				t.Fatal("stalled reverse read survived relay termination")
			}
		})
	}
}
