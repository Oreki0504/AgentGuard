package networkgateway

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"

	"github.com/Oreki0504/AgentGuard/internal/runtime/sandbox/linux"
	"golang.org/x/sys/unix"
)

// Endpoint exists from trusted admission until the Workload is drained.
// Each preconnected stream can carry exactly one loopback connection. No
// task identity, address or credential is read from the activation byte.
type Endpoint struct {
	pin      *os.File
	name     string
	stop     context.CancelFunc
	listener *net.UnixListener
	wg       sync.WaitGroup
	once     sync.Once
	err      error
}

func (g *Gateway) Open(ctx context.Context, workload string) (*Endpoint, error) {
	if g == nil || g.task == "" || g.subject == "" || ctx == nil || !identity.MatchString(workload) || ctx.Err() != nil {
		return nil, errors.New("invalid network workload binding")
	}
	dir, err := os.MkdirTemp("/tmp", "agentguard-network-")
	if err != nil {
		return nil, err
	}
	name := filepath.Join(dir, "gateway.sock")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: name})
	if err != nil {
		return nil, errors.Join(err, os.Remove(dir))
	}
	l.SetUnlinkOnClose(false)
	ctx, stop := context.WithCancel(ctx)
	e := &Endpoint{name: name, stop: stop, listener: l}
	if err := os.Chmod(name, 0600); err != nil {
		return nil, errors.Join(err, e.Close())
	}
	fd, err := unix.Open(name, unix.O_PATH|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errors.Join(err, e.Close())
	}
	e.pin = os.NewFile(uintptr(fd), name)
	context.AfterFunc(ctx, func() { l.Close() })
	e.wg.Go(func() {
		for range linux.ProxyConnections {
			conn, err := l.AcceptUnix()
			if err != nil {
				stop()
				return
			}
			e.wg.Go(func() {
				defer conn.Close()
				interrupt := context.AfterFunc(ctx, func() { conn.Close() })
				defer interrupt()
				var marker [1]byte
				if _, err := io.ReadFull(conn, marker[:]); err == nil && marker[0] == linux.ProxyActivate && ctx.Err() == nil {
					g.serve(ctx, workload, conn)
				}
			})
		}
		// All relay slots are assigned. The socket cannot be reused.
		l.Close()
	})
	return e, nil
}

// Pin is borrowed by the trusted launcher session and never passed to a guest.
func (e *Endpoint) Pin() *os.File { return e.pin }

func (e *Endpoint) Close() error {
	if e == nil {
		return nil
	}
	e.once.Do(func() {
		e.stop()
		e.listener.Close()
		e.wg.Wait()
		if e.pin != nil {
			e.err = e.pin.Close()
		}
		e.err = errors.Join(e.err, os.Remove(e.name), os.Remove(filepath.Dir(e.name)))
	})
	return e.err
}
