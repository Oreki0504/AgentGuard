package linux

import (
	"os"
	"slices"
	"syscall"
	"testing"
)

func TestNetworkNamespaceRequired(t *testing.T) {
	const required = syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS | syscall.CLONE_NEWPID | syscall.CLONE_NEWNET
	if got := namespaceAttributes().Cloneflags; got&required != required {
		t.Fatalf("missing sandbox namespace: flags=%#x", got)
	}
}

func TestGoMountRoles(t *testing.T) {
	c := testConfig(t)
	c.GoRoot, c.GoCache = "/opt/release", "/tmp/task-cache"
	c.Mounts = []BindMount{{Source: "/tmp/project", Target: "/workspace", ReadOnly: true}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Config){
		"missing root":       func(c *Config) { c.GoRoot = "" },
		"missing cache":      func(c *Config) { c.GoCache = "" },
		"relative":           func(c *Config) { c.GoRoot = "go" },
		"filesystem root":    func(c *Config) { c.GoCache = "/" },
		"noncanonical":       func(c *Config) { c.GoCache = "/tmp/../tmp/cache" },
		"nested cache":       func(c *Config) { c.GoCache = c.GoRoot + "/cache" },
		"rootfs alias":       func(c *Config) { c.GoRoot = c.Rootfs },
		"workspace alias":    func(c *Config) { c.GoCache = c.Mounts[0].Source },
		"workspace ancestor": func(c *Config) { c.GoRoot = "/tmp" },
		"approved file":      func(c *Config) { c.GoCache = "/usr/bin" },
		"legacy mapping":     func(c *Config) { c.Mounts = []BindMount{{Source: "/tmp/other", Target: "/scratch"}} },
	} {
		t.Run(name, func(t *testing.T) {
			bad := c
			change(&bad)
			if err := bad.Validate(); err == nil {
				t.Fatal("invalid Go layout accepted")
			}
		})
	}
	for _, target := range []string{"/opt", "/opt/go", "/opt/go/bin", "/cache", "/cache/go", "/cache/go/x", "/build", "/build/x"} {
		legacy := testConfig(t)
		legacy.Mounts = []BindMount{{Source: "/tmp/ordinary", Target: target}}
		if err := legacy.Validate(); err == nil {
			t.Fatalf("ordinary mount accepted at reserved target %q", target)
		}
		legacy.Mounts = nil
		legacy.Files = append(legacy.Files, File{Source: "/usr/bin/dash", Target: target})
		if err := legacy.Validate(); err == nil {
			t.Fatalf("ordinary file accepted at reserved target %q", target)
		}
	}
}

func TestGoSessionPins(t *testing.T) {
	pin := func() *os.File {
		f, err := PinDirectory(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	bootstrap := func() *os.File {
		f, err := os.Open("/usr/bin/dash")
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	ws, root, cache := pin(), pin(), pin()
	c := testConfig(t)
	c.GoRoot, c.GoCache = root.Name(), cache.Name()
	for _, workspace := range []*os.File{nil, ws} {
		pins := []*os.File{root, cache}
		if workspace != nil {
			c.Mounts = []BindMount{{Source: ws.Name(), Target: "/workspace"}}
			pins = append([]*os.File{ws}, pins...)
		}
		b := bootstrap()
		s, err := PrepareGo(c, b, workspace, root, cache)
		if err != nil {
			t.Fatal(err)
		}
		files := s.ExtraFiles()
		if len(files) != 4+len(c.Files)+len(pins) || files[len(files)-2] != b {
			t.Fatal("incorrect launcher descriptor contract")
		}
		for i, p := range pins {
			fd := files[2+len(c.Files)+i]
			if fd == p || fd.Name() != p.Name() || CheckDirectory(fd) != nil {
				t.Fatalf("incorrect borrowed source at index %d", i)
			}
		}
		s.Close()
		for _, p := range pins {
			if err := CheckDirectory(p); err != nil {
				t.Fatal("task pin consumed by session", err)
			}
		}
	}
	for name, start := range map[string]func(*os.File) (*Session, error){
		"unpinned":          func(b *os.File) (*Session, error) { return Prepare(c, b) },
		"workspace only":    func(b *os.File) (*Session, error) { return PrepareWithWorkspace(c, b, ws) },
		"missing workspace": func(b *os.File) (*Session, error) { return PrepareGo(c, b, nil, root, cache) },
		"missing cache":     func(b *os.File) (*Session, error) { return PrepareGo(c, b, ws, root, nil) },
		"swapped sources":   func(b *os.File) (*Session, error) { return PrepareGo(c, b, ws, cache, root) },
	} {
		t.Run(name, func(t *testing.T) {
			b := bootstrap()
			if s, err := start(b); err == nil {
				s.Close()
				t.Fatal("incomplete or mismatched pins accepted")
			}
			if _, err := b.Stat(); err == nil {
				t.Fatal("bootstrap leaked on rejection")
			}
		})
	}
	for _, p := range []*os.File{root, cache} {
		if err := os.Rename(p.Name(), p.Name()+".old"); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(p.Name(), 0700); err != nil {
			t.Fatal(err)
		}
		if s, err := PrepareGo(c, bootstrap(), ws, root, cache); err == nil {
			s.Close()
			t.Fatal("replacement accepted", p.Name())
		}
		if err := os.Remove(p.Name()); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(p.Name()+".old", p.Name()); err != nil {
			t.Fatal(err)
		}
	}
}

func TestGoMountEnforcement(t *testing.T) {
	c := testConfig(t)
	want := []privateArea{{"/tmp", 16, true}, {"/workspace", 16, true}}
	if !slices.Equal(c.privateAreas(), want) {
		t.Fatal("shell tmpfs layout changed")
	}
	c.GoRoot, c.GoCache = "/opt/release", "/tmp/task-cache"
	c.Mounts = []BindMount{{Source: "/tmp/project", Target: "/workspace", ReadOnly: true}}
	want = []privateArea{{"/tmp", 64, true}, {"/build", 512, false}}
	if !slices.Equal(c.privateAreas(), want) {
		t.Fatal("incorrect Go tmpfs layout")
	}
	const base = syscall.MS_NOSUID | syscall.MS_NODEV
	const ro, nx = syscall.MS_RDONLY, syscall.MS_NOEXEC
	type spec struct {
		flags int64
		miB   uint64
	}
	mounts := map[string]spec{
		"/": {base | ro, 64}, "/workspace": {base | ro | nx, 0}, "/tmp": {base | nx, 64},
		"/build": {base, 512}, "/cache/go": {base | nx, 0}, "/opt/go": {base | ro, 0},
	}
	for _, m := range c.directories() {
		wantFlags := uintptr(mounts[m.Target].flags | syscall.MS_BIND | syscall.MS_REMOUNT)
		if got := m.remountFlags(); got != wantFlags {
			t.Fatalf("target %s remount flags %#x, want %#x", m.Target, got, wantFlags)
		}
	}
	check := func(incorrect string, change func(*syscall.Statfs_t)) error {
		return checkBootstrapMounts(c, func(path string, fs *syscall.Statfs_t) error {
			m, ok := mounts[path]
			if !ok {
				return syscall.ENOENT
			}
			fs.Flags, fs.Type, fs.Frsize, fs.Blocks = m.flags, 0x01021994, 4096, m.miB<<8
			if path == incorrect {
				change(fs)
			}
			return nil
		})
	}
	if err := check("", nil); err != nil {
		t.Fatal(err)
	}
	for path, m := range mounts {
		for _, flag := range []int64{ro, nx, syscall.MS_NOSUID, syscall.MS_NODEV} {
			if err := check(path, func(fs *syscall.Statfs_t) { fs.Flags ^= flag }); err == nil {
				t.Fatalf("changed flag %#x on %s accepted", flag, path)
			}
		}
		if m.miB != 0 && check(path, func(fs *syscall.Statfs_t) { fs.Blocks++ }) == nil {
			t.Fatalf("incorrect tmpfs capacity accepted for %s", path)
		}
	}
}
