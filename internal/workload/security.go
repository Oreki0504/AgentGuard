package workload

import "fmt"

// Isolation describes the required security boundary, not a platform mechanism.
type Isolation string

const (
	// IsolationRestricted requires the Runtime's restricted sandbox. A backend
	// that cannot provide it must reject the workload, never run it directly.
	IsolationRestricted Isolation = "restricted"
)

// WorkspaceAccess describes access to the task's files. None still permits a
// private, temporary working directory. An empty value is legacy configuration.
type WorkspaceAccess string

const (
	WorkspaceNone      WorkspaceAccess = "none"
	WorkspaceReadOnly  WorkspaceAccess = "read_only"
	WorkspaceReadWrite WorkspaceAccess = "read_write"
)

func (a WorkspaceAccess) Valid() bool {
	return a == WorkspaceNone || a == WorkspaceReadOnly || a == WorkspaceReadWrite
}

// SecuritySpec carries platform-neutral security intent. WorkspaceID is an
// opaque logical identifier. A separate trusted binding resolves the source.
// The zero value preserves the operator configuration for legacy callers.
type SecuritySpec struct {
	Isolation   Isolation
	Workspace   WorkspaceAccess
	WorkspaceID string
}

func (s SecuritySpec) Validate() error {
	switch s.Isolation {
	case "", IsolationRestricted:
	default:
		return fmt.Errorf("unsupported security isolation %q", s.Isolation)
	}
	if s.Workspace == "" && s.WorkspaceID == "" {
		return nil
	}
	if s.Isolation != IsolationRestricted || !s.Workspace.Valid() || s.WorkspaceID == "" || len(s.WorkspaceID) > 128 {
		return fmt.Errorf("workspace requires restricted isolation, a valid access mode and a logical ID")
	}
	for _, c := range s.WorkspaceID {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '-' || c == '_' || c == '.' || c == ':') {
			return fmt.Errorf("invalid workspace ID")
		}
	}
	return nil
}
