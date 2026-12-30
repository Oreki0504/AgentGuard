// Package credential handles one local ChatGPT registration. Only the model
// gateway receives a token source. No token is exposed in a guest environment.
package credential

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const accountFile = "chatgpt.json"

var (
	errStore = errors.New("ChatGPT credential store unavailable or not private")
	errLogin = errors.New("ChatGPT sign-in required")
)

type account struct {
	Host    string `json:"ext_agent_host_id"`
	Client  string `json:"client_id,omitempty"`
	Subject string `json:"subject,omitempty"`
	// Changes on every login. In-flight tasks cannot follow a re-login.
	Session string        `json:"session,omitempty"`
	ID      string        `json:"id_token,omitempty"`
	Access  string        `json:"access_token,omitempty"`
	Refresh string        `json:"refresh_token,omitempty"`
	Scope   string        `json:"scope,omitempty"`
	Expiry  time.Time     `json:"expiry,omitzero"`
	Pending *pendingGrant `json:"pending,omitempty"`
}

// A provider may rotate the refresh token before its signing keys are
// available. Keep the new bearer separate from the usable access_token.
type pendingGrant struct {
	ID     string    `json:"id_token"`
	Access string    `json:"access_token"`
	Expiry time.Time `json:"expiry"`
}

func (a account) registration() account {
	return account{Host: a.Host, Client: a.Client, Subject: a.Subject}
}

func newHostID() string {
	var id [16]byte
	rand.Read(id[:])
	id[6] = id[6]&0x0f | 0x40
	id[8] = id[8]&0x3f | 0x80
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", id[0:4], id[4:6], id[6:8], id[8:10], id[10:16])
}

func Dir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil || !filepath.IsAbs(base) || base == "/" || base != filepath.Clean(base) {
		return "", errStore
	}
	return filepath.Join(base, "agentguard", "credentials"), nil
}

// Walk each component without following links. Both creation and replacement
// are descriptor-relative in the very directory used for serialization.
func openStore(path string) (int, error) {
	if !filepath.IsAbs(path) || path == "/" || filepath.Clean(path) != path {
		return -1, errStore
	}
	const flags = unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_DIRECTORY | unix.O_RDONLY
	fd, err := unix.Open("/", flags, 0)
	if err != nil {
		return -1, errStore
	}
	for _, part := range strings.Split(path[1:], "/") {
		next, e := unix.Openat(fd, part, flags, 0)
		if errors.Is(e, unix.ENOENT) {
			if e = unix.Mkdirat(fd, part, 0700); e == nil || errors.Is(e, unix.EEXIST) {
				next, e = unix.Openat(fd, part, flags, 0)
			}
		}
		unix.Close(fd)
		if e != nil {
			return -1, errStore
		}
		fd = next
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&07777 != 0700 {
		unix.Close(fd)
		return -1, errStore
	}
	return fd, nil
}

func locked(ctx context.Context, path string, do func(int, account) error) error {
	fd, err := openStore(path)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EWOULDBLOCK) {
			return errStore
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
	n, err := unix.Openat(fd, accountFile, unix.O_NOFOLLOW|unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return do(fd, account{})
	}
	if err != nil {
		return errStore
	}
	file := os.NewFile(uintptr(n), accountFile)
	defer file.Close()
	var st unix.Stat_t
	if unix.Fstat(n, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 ||
		st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
		return errStore
	}
	data, err := io.ReadAll(io.LimitReader(file, 128<<10))
	var a account
	if err != nil || len(data) >= 128<<10 || json.Unmarshal(data, &a) != nil || a.Host == "" ||
		(a.Subject == "") != (a.Client == "") || a.Client == dynamicClient {
		return errStore
	}
	return do(fd, a)
}

func save(fd int, a account) error {
	data, err := json.Marshal(a)
	if err != nil || len(data) >= 128<<10 {
		return errStore
	}
	name := ".save-" + rand.Text()
	n, err := unix.Openat(fd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return errStore
	}
	f := os.NewFile(uintptr(n), name)
	_, err = f.Write(data)
	if errors.Join(err, f.Sync(), f.Close()) != nil || unix.Renameat(fd, name, fd, accountFile) != nil {
		unix.Unlinkat(fd, name, 0)
		return errStore
	}
	if unix.Fsync(fd) != nil {
		return errStore
	}
	return nil
}
