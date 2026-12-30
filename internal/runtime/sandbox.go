package runtime

import (
	"time"

	"github.com/Oreki0504/AgentGuard/internal/networkgateway"
	"github.com/Oreki0504/AgentGuard/internal/runtime/sandbox/linux"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

// SandboxConfig is trusted operator configuration, not Workload input. A nil
// Sandbox selects the existing direct execution mode, explicitly at Runtime
// construction, only for legacy Specs with empty security intent. An explicit
// restricted intent requires a Sandbox. Sandbox errors never fall back to
// direct execution.
type SandboxConfig struct {
	Launcher        string
	RootfsBase      string
	StartupTimeout  time.Duration
	Files           []linux.File
	Mounts          []linux.BindMount
	Network         *networkgateway.Gateway // nil means Disabled
	goRoot, goCache string                  // private task mappings only
}

func validateLauncher(name string) error {
	return linux.ValidateTrustedExecutable(name)
}

func (s SandboxConfig) launchConfig(id string, spec workload.Spec, lifecycle Lifecycle, rootfs string) linux.Config {
	dir := spec.WorkingDir
	if dir == "" {
		dir = "/"
	}
	env := append([]string{}, spec.Env...)
	if s.goRoot != "" {
		env = append(env, GoParallelismEnv(spec.Resources))
	}
	if s.Network != nil {
		for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
			env = append(env, name+"=http://"+linux.ProxyAddress)
		}
	}
	return linux.Config{Version: linux.Version, WorkloadID: id, Controlled: s.Network != nil,
		Argv: append([]string{spec.Command}, spec.Args...), Env: env,
		WorkingDir: dir, Rootfs: rootfs, StartupTimeout: s.StartupTimeout,
		OnGuestExit: lifecycle.OnGuestExit, TerminationGrace: lifecycle.TerminationGrace,
		GoRoot: s.goRoot, GoCache: s.goCache,
		Files: append([]linux.File(nil), s.Files...), Mounts: append([]linux.BindMount(nil), s.Mounts...)}
}
