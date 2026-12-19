package audit

import "testing"

func TestIsNilSink(t *testing.T) {
	for _, sink := range []Sink{nil, SinkFunc(nil), (*DiscardSink)(nil)} {
		if !IsNilSink(sink) {
			t.Errorf("missed nil sink of type %T", sink)
		}
	}
	for _, sink := range []Sink{DiscardSink{}, &DiscardSink{}, SinkFunc(func(Event) {})} {
		if IsNilSink(sink) {
			t.Errorf("rejected valid sink of type %T", sink)
		}
	}
}

func TestSinkFuncRecordsEvent(t *testing.T) {
	var got Event

	sink := SinkFunc(func(event Event) {
		got = event
	})

	want := Event{
		Type:       EventWorkloadStarted,
		WorkloadID: "test-workload",
		PID:        1234,
	}

	sink.Record(want)

	if got.Type != want.Type {
		t.Fatalf(
			"unexpected event type: got %q, want %q",
			got.Type,
			want.Type,
		)
	}

	if got.WorkloadID != want.WorkloadID {
		t.Fatalf(
			"unexpected workload ID: got %q, want %q",
			got.WorkloadID,
			want.WorkloadID,
		)
	}

	if got.PID != want.PID {
		t.Fatalf(
			"unexpected PID: got %d, want %d",
			got.PID,
			want.PID,
		)
	}
}
