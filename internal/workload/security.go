package workload

import "fmt"

// Isolation describes the required security boundary, not a platform mechanism.
type Isolation string

const (
	// IsolationRestricted requires the Runtime's restricted sandbox. A backend
	// that cannot provide it must reject the workload, never run it directly.
	IsolationRestricted Isolation = "restricted"
)

// SecuritySpec carries platform-neutral security intent. It cannot select host
// paths, kernel controls or an unsafe execution mode. The zero value preserves
// the trusted Runtime configuration for existing callers; new sandbox callers
// should explicitly request IsolationRestricted.
type SecuritySpec struct {
	Isolation Isolation
}

func (s SecuritySpec) Validate() error {
	switch s.Isolation {
	case "", IsolationRestricted:
		return nil
	default:
		return fmt.Errorf("unsupported security isolation %q", s.Isolation)
	}
}
