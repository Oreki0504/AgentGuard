package task

import (
	"errors"
	"time"
)

const (
	Shell = "shell"
	Go    = "go"
)

type Sandbox struct {
	Profile, Launcher, CgroupRoot, Fuse2fs string
	GoRoot, GoVersion                      string
	StartupTimeout                         time.Duration
	ShellTimeout                           time.Duration
	ReadOnly                               bool
	MaxShellCalls                          uint64
}

var errCleanup = errors.New("task cleanup unconfirmed")
