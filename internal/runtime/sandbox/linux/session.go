package linux

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const oPath = 0x200000

// PinDirectory retains the operator's directory identity across launches.
// The caller owns the returned file and must close it after the last launch.
func PinDirectory(name string) (*os.File, error) {
	return openSource(name, true)
}

// CheckDirectory verifies the current binding without transferring ownership.
func CheckDirectory(pin *os.File) error {
	current, err := reopenVerifiedDirectory(pin.Name(), pin)
	if err != nil {
		return err
	}
	return current.Close()
}

// openSource pins every path component with openat and rejects symlinks. A
// later rename cannot redirect a previously authorized source to another file.
func openSource(name string, directory bool) (*os.File, error) {
	if !cleanAbsolute(name) || name == "/" {
		return nil, fmt.Errorf("invalid source path")
	}
	fd, err := syscall.Open("/", oPath|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(strings.TrimPrefix(name, "/"), "/")
	for i, part := range parts {
		flags := syscall.O_CLOEXEC | syscall.O_NOFOLLOW | oPath | syscall.O_DIRECTORY
		if i == len(parts)-1 && !directory {
			flags = syscall.O_CLOEXEC | syscall.O_NOFOLLOW | syscall.O_RDONLY | syscall.O_NONBLOCK
		}
		next, openErr := syscall.Openat(fd, part, flags, 0)
		syscall.Close(fd)
		if openErr != nil {
			return nil, openErr
		}
		fd = next
	}
	f := os.NewFile(uintptr(fd), name)
	info, err := f.Stat()
	if err != nil || (directory && !info.IsDir()) || (!directory && !info.Mode().IsRegular()) {
		f.Close()
		return nil, fmt.Errorf("source is not an approved regular file/directory")
	}
	return f, nil
}

type Session struct {
	config      *os.File
	read, write *os.File
	sources     []*os.File
	bootstrap   *os.File
	// lifeRead goes to the launcher; this process keeps lifeWrite open for
	// the whole run. The launcher sees EOF if the Runtime died before the
	// launcher armed its parent-death signal.
	lifeRead, lifeWrite *os.File
}

// Prepare takes ownership of bootstrap on success and failure. The trusted
// Runtime pins this handle from BootstrapPath before calling Prepare.
func Prepare(c Config, bootstrap *os.File) (*Session, error) {
	return prepare(c, bootstrap, nil)
}

// PrepareWithWorkspace also checks the one task directory against its
// long-lived pin. The session owns its own verified handle, never the pin.
// A task cannot inherit other directory mappings from the legacy profile.
func PrepareWithWorkspace(c Config, bootstrap, pin *os.File) (*Session, error) {
	if pin == nil || len(c.Mounts) != 1 || c.Mounts[0].Target != "/workspace" || c.Mounts[0].Source != pin.Name() {
		if bootstrap != nil {
			bootstrap.Close()
		}
		return nil, fmt.Errorf("expected a single pinned workspace")
	}
	return prepare(c, bootstrap, []*os.File{pin})
}

// PrepareGo borrows the trusted Task pins. The optional workspace pin
// precedes the GOROOT and cache pins in the descriptor order. A missing
// workspace mapping gives the Guest a private, temporary /workspace.
func PrepareGo(c Config, bootstrap, workspacePin, rootPin, cachePin *os.File) (*Session, error) {
	if c.GoRoot == "" || rootPin == nil || cachePin == nil {
		if bootstrap != nil {
			bootstrap.Close()
		}
		return nil, fmt.Errorf("expected pinned Go toolchain and cache")
	}
	var pins []*os.File
	if workspacePin != nil {
		pins = append(pins, workspacePin)
	}
	return prepare(c, bootstrap, append(pins, rootPin, cachePin))
}

func prepare(c Config, bootstrap *os.File, pins []*os.File) (*Session, error) {
	s := &Session{bootstrap: bootstrap}
	ok := false
	defer func() {
		if !ok {
			s.Close()
		}
	}()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if bootstrap == nil {
		return nil, fmt.Errorf("missing trusted bootstrap source")
	}
	directories := c.directories()
	if (pins != nil || c.GoRoot != "") && len(pins) != len(directories) {
		return nil, fmt.Errorf("directory pin count mismatch")
	}
	var err error
	// Unlink the config immediately: no persistent secret-bearing config and no
	// dependence on a pipe buffer fitting the entire configuration.
	s.config, err = os.CreateTemp(filepath.Dir(c.Rootfs), ".agentguard-config-")
	if err != nil {
		return nil, err
	}
	if err = os.Remove(s.config.Name()); err != nil {
		return nil, err
	}
	if err = writeFrame(s.config, c, MaxConfigSize); err != nil {
		return nil, err
	}
	if _, err = s.config.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	for _, f := range c.Files {
		source, err := openSource(f.Source, false)
		if err != nil {
			return nil, fmt.Errorf("open approved tool: %w", err)
		}
		s.sources = append(s.sources, source)
	}
	var identities []os.FileInfo
	for i, m := range directories {
		var source *os.File
		if pins != nil {
			if pins[i].Name() != m.Source {
				return nil, fmt.Errorf("incorrect directory pin for %s", m.Target)
			}
			// Check the exact descriptor passed to the Launcher. A path
			// check followed by another open would allow replacement.
			source, err = reopenVerifiedDirectory(m.Source, pins[i])
		} else {
			source, err = openSource(m.Source, true)
		}
		if err != nil {
			return nil, fmt.Errorf("open approved directory: %w", err)
		}
		s.sources = append(s.sources, source)
		if c.GoRoot != "" {
			info, err := source.Stat()
			if err != nil {
				return nil, err
			}
			for _, other := range identities {
				if os.SameFile(info, other) {
					return nil, fmt.Errorf("aliased Go profile directories")
				}
			}
			identities = append(identities, info)
		}
	}
	if c.Controlled != (c.ProxyPin != nil) {
		return nil, fmt.Errorf("missing or unexpected proxy descriptor")
	}
	if c.Controlled {
		info, err := c.ProxyPin.Stat()
		if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0600 {
			return nil, fmt.Errorf("expected the private gateway socket")
		}
		fd, err := unix.FcntlInt(c.ProxyPin.Fd(), unix.F_DUPFD_CLOEXEC, 3)
		if err != nil {
			return nil, err
		}
		s.sources = append(s.sources, os.NewFile(uintptr(fd), "proxy"))
	}
	s.read, s.write, err = os.Pipe()
	if err != nil {
		return nil, err
	}
	s.lifeRead, s.lifeWrite, err = os.Pipe()
	if err != nil {
		return nil, err
	}
	ok = true
	return s, nil
}

func (s *Session) ExtraFiles() []*os.File {
	files := append([]*os.File{s.config, s.write}, s.sources...)
	return append(files, s.bootstrap, s.lifeRead)
}

// Started closes the host's copies of all child endpoints and source handles.
func (s *Session) Started(int) error {
	if s.config != nil {
		s.config.Close()
		s.config = nil
	}
	if s.write != nil {
		s.write.Close()
		s.write = nil
	}
	for _, f := range s.sources {
		f.Close()
	}
	s.sources = nil
	if s.bootstrap != nil {
		s.bootstrap.Close()
		s.bootstrap = nil
	}
	if s.lifeRead != nil {
		s.lifeRead.Close()
		s.lifeRead = nil
	}
	return nil
}

// Next returns the next status message after READY. It honors ctx.
func (s *Session) Next(ctx context.Context) (Message, error) {
	return s.readContext(ctx)
}

func (s *Session) readContext(ctx context.Context) (Message, error) {
	// stop does not join a running callback. Session.Close may clear s.read
	// after this method returns, so keep the file itself in the callback.
	r := s.read
	stop := context.AfterFunc(ctx, func() { r.Close() })
	defer stop()
	m, err := ReadMessage(r)
	if ctx.Err() != nil {
		return m, ctx.Err()
	}
	return m, err
}

func (s *Session) WaitReady(ctx context.Context) error {
	m, err := s.readContext(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return &Failure{Stage: "init", Reason: "launcher exited before READY"}
		}
		return &Failure{Stage: "protocol", Reason: "cannot read READY: " + err.Error()}
	}
	if m.Type == "ERROR" {
		return messageError(m)
	}
	if m.Type != "READY" {
		return &Failure{Stage: "protocol", Reason: "expected READY, received " + m.Type}
	}
	return nil
}

// WaitResult skips GUEST_EXITED and returns the guest exit code from EXIT.
func (s *Session) WaitResult(ctx context.Context) (int, error) {
	for {
		m, err := s.readContext(ctx)
		if err != nil {
			return -1, &Failure{Stage: "protocol", Reason: "missing or malformed EXIT"}
		}
		switch m.Type {
		case MessageGuestExited:
			continue
		case MessageError:
			return -1, messageError(m)
		case MessageExit:
			return *m.ExitCode, nil
		default:
			return -1, &Failure{Stage: "protocol", Reason: "expected EXIT"}
		}
	}
}

func (s *Session) Close() {
	s.Started(0)
	if s.read != nil {
		s.read.Close()
		s.read = nil
	}
	if s.lifeWrite != nil {
		s.lifeWrite.Close()
		s.lifeWrite = nil
	}
}
