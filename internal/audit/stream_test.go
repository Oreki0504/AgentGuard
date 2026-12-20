package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"testing"
	"testing/synctest"
	"time"
)

func TestStreamOrderAndRedaction(t *testing.T) {
	var buf bytes.Buffer
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := NewStream(&buf, time.Second, cancel)
	s.Record(Event{Type: EventWorkloadFailed, Detail: "/private/path"})
	s.Record(Event{Type: EventToolCompleted, CleanupFailed: true, ResourcesRetained: true})
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(buf.Bytes(), []byte("private")) || bytes.Contains(buf.Bytes(), []byte("detail")) {
		t.Fatal("diagnostics reached audit stream")
	}
	d := json.NewDecoder(&buf)
	var first, last Event
	if d.Decode(&first) != nil || first.Type != EventWorkloadFailed || d.Decode(&last) != nil ||
		last.Type != EventToolCompleted || !last.CleanupFailed || !last.ResourcesRetained {
		t.Fatalf("invalid event stream %+v, %+v", first, last)
	}
	if err := s.Close(); err != nil || ctx.Err() != nil {
		t.Fatal("unexpected stream failure", err, ctx.Err())
	}
}

func TestStreamFailsClosed(t *testing.T) {
	for _, mode := range []string{"stalled", "overflow", "broken", "close"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				r, w := io.Pipe()
				defer w.Close()
				defer r.Close()
				s := NewStream(w, time.Second, cancel)
				start := time.Now()
				if mode == "broken" {
					r.Close()
				}
				s.Record(Event{Type: EventWorkloadStarted})
				synctest.Wait()
				if mode == "overflow" {
					for i := 0; i <= cap(s.queue); i++ {
						s.Record(Event{Type: EventCleanupStarted})
					}
				}
				if mode != "close" {
					// No flush from a running command. A blocked Write must
					// still cause the workload's parent context to be canceled.
					<-ctx.Done()
					if err := s.Flush(); !errors.Is(err, ErrUnavailable) {
						t.Fatal("successful flush", err)
					}
				}
				if err := s.Close(); !errors.Is(err, ErrUnavailable) {
					t.Fatal("successful close", err)
				}
				synctest.Wait()
				if ctx.Err() == nil || time.Since(start) > time.Second {
					t.Fatal("failed to cancel on time")
				}
				if (mode == "overflow" || mode == "broken") && !time.Now().Equal(start) {
					t.Fatal("queue overflow or pipe error waited for a timeout")
				}
				r.Close()
				<-s.done
			})
		})
	}
}
