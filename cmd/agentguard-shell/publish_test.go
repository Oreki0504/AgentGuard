package main

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

func stageForTest(t *testing.T, deadline time.Time) (string, string) {
	t.Helper()
	parent := t.TempDir()
	stage, err := os.MkdirTemp(parent, ".agentguard-output.")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "result"), []byte("candidate"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "publish-before"), []byte(strconv.FormatInt(deadline.UnixNano(), 10)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return stage, filepath.Join(parent, "owner")
}

func TestPublicationClosedBeforeLink(t *testing.T) {
	for _, mode := range []string{"canceled", "expired"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				stage, dst := stageForTest(t, time.Now().Add(time.Second))
				want := context.Canceled
				if mode == "expired" {
					time.Sleep(time.Second)
					want = context.DeadlineExceeded
				} else {
					cancel()
				}
				err := publishStaged(ctx, stage, dst, func(string, string) error {
					t.Fatal("attempted a link after cancellation or expiry")
					return nil
				})
				if !errors.Is(err, want) {
					t.Fatalf("got %v, want %v", err, want)
				}
				for _, path := range []string{stage, dst} {
					if _, err := os.Stat(path); !os.IsNotExist(err) {
						t.Fatal("unexpected publication or leftover staging", path, err)
					}
				}
			})
		})
	}
}

func TestPublicationSignalDuringLink(t *testing.T) {
	// Deliver a real signal after entry to the commit operation and ensure
	// it was observed before returning the operation's success or failure.
	for _, exists := range []bool{false, true} {
		stage, dst := stageForTest(t, time.Now().Add(time.Minute))
		if exists {
			if err := os.WriteFile(dst, []byte("original"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		ctx, stop := signal.NotifyContext(t.Context(), syscall.SIGTERM)
		err := publishStaged(ctx, stage, dst, func(src, dst string) error {
			err := os.Link(src, dst)
			if e := syscall.Kill(os.Getpid(), syscall.SIGTERM); e != nil {
				t.Fatal(e)
			}
			select {
			case <-ctx.Done():
			case <-time.After(3 * time.Second):
				t.Fatal("missed SIGTERM")
			}
			return err
		})
		stop()
		data, readErr := os.ReadFile(dst)
		if exists {
			if !os.IsExist(err) || readErr != nil || string(data) != "original" {
				t.Fatal("failure or existing result lost", err, readErr)
			}
		} else if err != nil || readErr != nil || string(data) != "candidate" {
			t.Fatal("cancellation overrode commit", err, readErr)
		}
	}
}

func TestPublicationSlowLinkAndPrivateCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stage, dst := stageForTest(t, time.Now().Add(time.Second))
		// Force rmdir to fail after publication. Never remove unrelated data.
		marker := filepath.Join(stage, "unrelated")
		if err := os.WriteFile(marker, nil, 0600); err != nil {
			t.Fatal(err)
		}
		err := publishStaged(t.Context(), stage, dst, func(src, dst string) error {
			time.Sleep(2 * time.Second)
			return os.Link(src, dst)
		})
		data, readErr := os.ReadFile(dst)
		if err != nil || readErr != nil || string(data) != "candidate" {
			t.Fatal("commit lost after slow link", err, readErr)
		}
		if _, err := os.Stat(marker); err != nil {
			t.Fatal("unrelated file removed", err)
		}
	})
}
