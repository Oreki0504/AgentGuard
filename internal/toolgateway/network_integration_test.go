package toolgateway

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/audit"
	"github.com/Oreki0504/AgentGuard/internal/networkgateway"
	agruntime "github.com/Oreki0504/AgentGuard/internal/runtime"
	"github.com/Oreki0504/AgentGuard/internal/runtime/sandbox/linux"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

const networkProbeEnv = "AGENTGUARD_TEST_PROXY_GUEST"

// Same approved client in both profiles. The only expected success is a
// verified TLS connection through the loopback relay to the operator fixture.
func TestNetworkGuest(t *testing.T) {
	mode := os.Getenv(networkProbeEnv)
	if mode == "" {
		return
	}
	label, err := os.ReadFile("/proc/self/attr/apparmor/current")
	if err != nil || string(label) != "agentguard-launcher//workload (enforce)\n" {
		t.Fatal("not in the confined guest")
	}
	if _, err := os.Stat("/.agentguard/proxy"); !os.IsNotExist(err) {
		t.Fatal("relay socket still visible")
	}
	for _, family := range []int{syscall.AF_UNIX, syscall.AF_INET6} {
		if fd, err := syscall.Socket(family, syscall.SOCK_STREAM, 0); err != syscall.EPERM {
			if err == nil {
				syscall.Close(fd)
			}
			t.Fatal("unexpected socket family")
		}
	}
	if fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0); err != syscall.EPERM {
		if err == nil {
			syscall.Close(fd)
		}
		t.Fatal("UDP available")
	}
	if mode == "disabled" {
		if os.Getenv("HTTP_PROXY") != "" || os.Getenv("HTTPS_PROXY") != "" {
			t.Fatal("unexpected endpoint")
		}
		if fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0); err != syscall.EPERM {
			if err == nil {
				syscall.Close(fd)
			}
			t.Fatal("unexpected TCP access")
		}
		return
	}
	if os.Getenv("HTTPS_PROXY") != "http://"+linux.ProxyAddress || os.Getenv("HTTP_PROXY") != os.Getenv("HTTPS_PROXY") {
		t.Fatal("missing relay")
	}
	dev, err := os.ReadFile("/proc/net/dev")
	if err != nil || strings.Count(string(dev), ":") != 1 || !strings.Contains(string(dev), "lo:") {
		t.Fatal("extra interface")
	}
	tr := &http.Transport{Proxy: http.ProxyFromEnvironment, DisableKeepAlives: true}
	client := &http.Client{Transport: tr, Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if got, err := client.Get("https://denied.invalid/"); err == nil {
		got.Body.Close()
		t.Fatal("unapproved destination accepted")
	}
	resp, err := client.Get("https://" + mode + "/")
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	resp.Body.Close()
	if err != nil || resp.StatusCode != 200 || string(data) != "agentguard-ok\n" {
		t.Fatal("wrong TLS fixture response")
	}
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		os.Unsetenv(name)
	}
	// A documentation address tests routing without contacting a real service.
	if c, err := net.DialTimeout("tcp4", "192.0.2.1:443", time.Second); err == nil {
		c.Close()
		t.Fatal("direct route")
	}
}

func TestControlledGatewayIntegration(t *testing.T) {
	target := os.Getenv("AGENTGUARD_TEST_PROXY_TARGET")
	if target == "" {
		t.Skip("requires a designated HTTPS fixture and delegated sandbox")
	}
	launcher, root := os.Getenv("AGENTGUARD_LAUNCHER"), os.Getenv("AGENTGUARD_CGROUP_ROOT")
	if launcher == "" || root == "" {
		t.Fatal("missing installed sandbox prerequisites")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"disabled", "controlled-a", "controlled-b"} {
		t.Run(id, func(t *testing.T) {
			t.Parallel()
			const ca = "/etc/ssl/certs/ca-certificates.crt"
			files, err := linux.ShellFiles()
			if err != nil {
				t.Fatal(err)
			}
			files = append(files, linux.File{Source: exe, Target: "/bin/probe"}, linux.File{Source: ca, Target: ca})
			log := &collector{}
			mode := "disabled"
			sandbox := &agruntime.SandboxConfig{Launcher: launcher, Files: files, StartupTimeout: linux.MaxStartupTimeout}
			if id != "disabled" {
				mode = target
				netgw, err := networkgateway.New(id, "operator", []string{target}, log)
				if err != nil {
					t.Fatal(err)
				}
				sandbox.Network = netgw
			}
			rt, err := agruntime.New(agruntime.Config{CgroupRoot: root, Audit: log, Sandbox: sandbox})
			if err != nil {
				t.Fatal(err)
			}
			storage := t.TempDir()
			if err := os.Chmod(storage, 0700); err != nil {
				t.Fatal(err)
			}
			cmd := Command{Executable: "/bin/probe", Args: []string{"-test.run=^TestNetworkGuest$"}, WorkingDir: "/workspace", Env: []string{networkProbeEnv + "=" + mode}}
			policy := StaticPolicy{ID: "probe", Version: "1", WorkspaceRoot: storage, Rules: []Rule{{
				TaskID: id, SubjectID: "operator", Command: cmd, Resource: "https-fixture",
				Limits: Limits{Timeout: time.Minute, Resources: workload.ResourceSpec{MemoryBytes: 256 << 20, MaxTasks: 128, CPUMilliCores: 500}},
			}}}
			if mode != "disabled" {
				for _, pair := range [][2]string{{"other", id}, {"operator", "other"}} {
					wrong := policy
					wrong.Rules = append([]Rule(nil), policy.Rules...)
					wrong.Rules[0].SubjectID, wrong.Rules[0].TaskID = pair[0], pair[1]
					if _, err := New(rt, wrong, log); err == nil {
						t.Fatal("accepted a mismatched network identity")
					}
				}
			}
			g, err := New(rt, policy, log)
			if err != nil {
				t.Fatal(err)
			}
			b, err := g.BindTask("operator", id)
			if err != nil {
				t.Fatal(err)
			}
			res := g.Execute(context.Background(), b, ToolRequest{Command: cmd, Capabilities: []Capability{CommandExecution}})
			if _, err := g.CloseTask(b); err != nil {
				t.Fatal(err)
			}
			if res.Outcome != Succeeded || res.Execution == nil || res.Execution.ExitCode != 0 {
				t.Fatalf("probe %s: %+v", res.Outcome, res.Execution)
			}
			var decisions []audit.Event
			for _, e := range log.events {
				if e.Gateway == "network" {
					if e.WorkloadID != res.WorkloadID || e.SubjectID != "operator" || e.TaskID != id || e.ConnectionID == "" {
						t.Fatal("wrong proxy identity")
					}
					decisions = append(decisions, e)
				}
			}
			if mode == "disabled" {
				if len(decisions) != 0 {
					t.Fatal("unexpected network decisions")
				}
			} else if len(decisions) != 2 || decisions[0].Reason != "not_allowed" || decisions[0].Address != "" ||
				decisions[1].Decision != "ALLOW" || decisions[1].BytesOut == 0 || decisions[1].BytesIn == 0 {
				t.Fatalf("unexpected network audit %+v", decisions)
			}
		})
	}
}
