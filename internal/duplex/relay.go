// Package duplex relays bytes between two full-duplex streams.
package duplex

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
)

// CloseWrite forwards EOF without closing the return path. Wrappers around
// net.Conn must pass this operation through to the underlying socket.
func CloseWrite(c net.Conn) error {
	if w, ok := c.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return errors.ErrUnsupported
}

// Relay owns both sockets. Requests may include buffered bytes already read
// from client. Only clean EOF can leave the reverse direction running.
func Relay(client net.Conn, requests io.Reader, upstream net.Conn, stop <-chan struct{}) error {
	var wg sync.WaitGroup
	// Close both sockets before waiting, even when a peer stalls on a write.
	defer wg.Wait()
	defer client.Close()
	defer upstream.Close()

	done := make(chan error, 2)
	copyTo := func(dst net.Conn, src io.Reader) {
		_, err := io.Copy(dst, src)
		if err == nil {
			err = CloseWrite(dst)
		}
		done <- err
	}
	wg.Go(func() { copyTo(upstream, requests) })
	wg.Go(func() { copyTo(client, upstream) })
	for range 2 {
		select {
		case <-stop:
			return context.Canceled
		case err := <-done:
			if err != nil {
				return err
			}
		}
	}
	return nil
}
