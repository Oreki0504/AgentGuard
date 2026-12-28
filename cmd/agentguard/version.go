package main

import (
	"fmt"
	"io"
	goruntime "runtime"
	"runtime/debug"

	"github.com/Oreki0504/AgentGuard/internal/runtime/sandbox/linux"
)

// version is set at build time: go build -ldflags "-X main.version=v0.1.0".
var version = "dev"

func commit() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	revision, modified := "unknown", false
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			revision = s.Value
		case "vcs.modified":
			modified = s.Value == "true"
		}
	}
	if modified {
		revision += " (modified)"
	}
	return revision
}

// printVersion never inspects the host.
func printVersion(w io.Writer) {
	fmt.Fprintf(w, "agentguard %s\ncommit: %s\ngo: %s\nlauncher protocol: v%d\nbootstrap protocol: v%d\n",
		version, commit(), goruntime.Version(), linux.Version, linux.BootstrapVersion)
}
