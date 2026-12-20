package runtime

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/audit"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

type stalledLog struct {
	started chan struct{}
	resume  chan struct{}
}

func (l *stalledLog) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte(`"type":"workload_started"`)) {
		close(l.started)
		<-l.resume
	}
	return len(p), nil
}

func TestSandboxStalledLogIntegration(t *testing.T) {
	cfg := sandboxIntegrationConfig(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	log := &stalledLog{started: make(chan struct{}), resume: make(chan struct{})}
	// The command must time out and drain before the audit watchdog fires.
	sink := audit.NewStream(log, 10*time.Second, cancel)
	defer func() {
		close(log.resume)
		if err := sink.Close(); err != nil {
			t.Error(err)
		}
	}()
	cfg.Audit = sink
	rt, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	spec := sandboxSpec("/bin/sh", "-c", "while :; do :; done")
	spec.Timeout = time.Second
	w, err := workload.New(fmt.Sprintf("stalled-log-%d", os.Getpid()), spec)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	result, runErr := rt.Run(ctx, w)
	select {
	case <-log.started:
	default:
		t.Fatalf("never reached workload_started: %+v, %v", result, runErr)
	}
	if !result.TimedOut || result.CleanupFailed || result.ResourcesRetained || ctx.Err() != nil || time.Since(start) > 8*time.Second {
		t.Fatalf("failed to drain while log stalled: %+v, %v", result, runErr)
	}
	if _, err := os.Stat(filepath.Join(cfg.CgroupRoot, cgroupName(w.ID()))); !os.IsNotExist(err) {
		t.Fatalf("cgroup leaked: %v", err)
	}
}
