package audit

import (
	"encoding/json"
	"errors"
	"io"
	"sync"
	"time"
)

// Stream writes ordered, redacted JSON lines for one session. Record never
// waits for the writer. Backpressure or a failed write cancels the session.
// The owner must stop producers before calling Close and must not reuse the
// writer on failure. An uninterruptible Write can strand at most one worker
// until the owner closes the pipe or the session process exits.
type Stream struct {
	queue   chan streamItem
	failed  chan struct{}
	done    chan struct{}
	once    sync.Once
	cancel  func()
	timeout time.Duration
}

type streamItem struct {
	event Event
	ack   chan struct{}
}

var ErrUnavailable = errors.New("audit stream unavailable")

func NewStream(w io.Writer, timeout time.Duration, cancel func()) *Stream {
	s := &Stream{
		queue: make(chan streamItem, 64), failed: make(chan struct{}),
		done: make(chan struct{}), timeout: timeout, cancel: cancel,
	}
	go s.write(w)
	return s
}

func (s *Stream) fail() {
	s.once.Do(func() {
		close(s.failed)
		s.cancel()
	})
}

func (s *Stream) write(w io.Writer) {
	defer close(s.done)
	enc := json.NewEncoder(w)
	for item := range s.queue {
		select {
		case <-s.failed:
			return
		default:
		}
		if item.ack != nil {
			close(item.ack)
			continue
		}
		// A pipe with an open but stalled reader never reports EPIPE.
		watch := time.AfterFunc(s.timeout, s.fail)
		err := enc.Encode(item.event)
		if !watch.Stop() || err != nil {
			s.fail()
			return
		}
	}
}

func (s *Stream) enqueue(item streamItem) {
	select {
	case s.queue <- item:
	case <-s.failed:
	default:
		s.fail()
	}
}

func (s *Stream) Record(e Event) {
	e.Detail = "" // Free-form Runtime diagnostics are not part of the wire format.
	s.enqueue(streamItem{event: e})
}

func (s *Stream) wait(done <-chan struct{}) error {
	timer := time.NewTimer(s.timeout)
	defer timer.Stop()
	select {
	case <-timer.C:
		s.fail()
	case <-s.failed:
	case <-done:
	}
	select {
	case <-s.failed:
		return ErrUnavailable
	default:
		return nil
	}
}

// Flush is a barrier between commands, never called by a lifecycle hook.
func (s *Stream) Flush() error {
	ack := make(chan struct{})
	s.enqueue(streamItem{ack: ack})
	return s.wait(ack)
}

func (s *Stream) Close() error {
	close(s.queue)
	return s.wait(s.done)
}
