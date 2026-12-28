package linux

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// The relay belongs to trusted PID 1. It never parses an HTTP request or
// accepts a destination. Its only inputs after setup are loopback TCP bytes.
type loopbackRelay struct {
	pin      *os.File
	listener net.Listener
	streams  []net.Conn
	stop     chan struct{}
	wg       sync.WaitGroup
}

var proxySource = regexp.MustCompile(`^/tmp/agentguard-network-[0-9]+/gateway\.sock$`)

// A bind source FD inherited from the host belongs to a different mount
// namespace. Reopen it locally and compare identities before mounting.
func localProxyPin(original *os.File, info os.FileInfo) (*os.File, error) {
	name, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", original.Fd()))
	if err != nil || !proxySource.MatchString(name) {
		return nil, errors.New("invalid proxy location")
	}
	parent, err := PinDirectory(filepath.Dir(name))
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	fd, err := unix.Openat(int(parent.Fd()), filepath.Base(name), unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) {
		f.Close()
		return nil, errors.New("proxy socket replaced")
	}
	return f, nil
}

func enableLoopback() error {
	// Refuse to change an existing host network even if launched incorrectly.
	data, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return err
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 3 || !strings.HasPrefix(strings.TrimSpace(lines[2]), "lo:") {
		return errors.New("expected a fresh network namespace")
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	ifr, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		return err
	}
	if flags := ifr.Uint16(); flags&unix.IFF_LOOPBACK == 0 || flags&unix.IFF_UP != 0 {
		return errors.New("loopback not isolated")
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	return unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr)
}

// Bind just the assigned socket into a temporary relay-only view. Connect
// the bounded pool before the guest exists. Unmount the socket and remove
// the placeholder before sealing the root. No path or FD survives guest exec.
func (r *loopbackRelay) prepare(root string) error {
	if err := enableLoopback(); err != nil {
		return err
	}
	info, err := r.pin.Stat()
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0600 {
		return errors.New("invalid relay pin")
	}
	name := filepath.Join(root, ".agentguard", "proxy")
	f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	local, err := localProxyPin(r.pin, info)
	if err != nil {
		return err
	}
	mountErr := unix.Mount(fmt.Sprintf("/proc/self/fd/%d", local.Fd()), name, "", unix.MS_BIND, "")
	if err := errors.Join(mountErr, closeVerified(local)); err != nil {
		return err
	}
	if err := unix.Mount("", name, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil {
		return err
	}
	current, err := os.Lstat(name)
	if err != nil || !os.SameFile(info, current) {
		return errors.New("gateway socket changed")
	}
	for range ProxyConnections {
		c, err := net.DialTimeout("unix", name, time.Second)
		if err != nil {
			return err
		}
		r.streams = append(r.streams, c)
	}
	if err := unix.Unmount(name, unix.MNT_DETACH); err != nil {
		return err
	}
	if err := os.Remove(name); err != nil {
		return err
	}
	if err := closeVerified(r.pin); err != nil {
		return err
	}
	r.pin = nil
	r.listener, err = net.Listen("tcp4", ProxyAddress)
	return err
}

func (r *loopbackRelay) start() {
	r.stop = make(chan struct{})
	r.wg.Go(func() {
		defer r.listener.Close()
		for _, stream := range r.streams {
			client, err := r.listener.Accept()
			if err != nil {
				return
			}
			r.wg.Go(func() { relayBytes(client, stream, r.stop) })
		}
	})
}

func relayBytes(client, stream net.Conn, stop <-chan struct{}) {
	if _, err := stream.Write([]byte{ProxyActivate}); err != nil {
		client.Close()
		stream.Close()
		return
	}
	// Closing only the upstream stream cannot unblock a pair of goroutines
	// stuck on a guest read and a guest write. Stop both directions directly.
	done := make(chan struct{}, 2)
	go func() { io.Copy(stream, client); done <- struct{}{} }()
	go func() { io.Copy(client, stream); done <- struct{}{} }()
	remaining := 2
	select {
	case <-done:
		remaining--
	case <-stop:
	}
	client.Close()
	stream.Close()
	for range remaining {
		<-done
	}
}

func (r *loopbackRelay) close() {
	if r.stop != nil {
		close(r.stop)
	}
	if r.pin != nil {
		r.pin.Close()
	}
	if r.listener != nil {
		r.listener.Close()
	}
	for _, c := range r.streams {
		c.Close()
	}
	r.wg.Wait()
}
