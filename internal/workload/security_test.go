package workload

import (
	"strings"
	"testing"
)

func TestSecurityIntentValidation(t *testing.T) {
	for _, isolation := range []Isolation{"", IsolationRestricted, "unknown", "none", "unsafe-direct", "Restricted", "restricted "} {
		t.Run(string(isolation), func(t *testing.T) {
			spec := Spec{Command: "/bin/sh", Security: SecuritySpec{Isolation: isolation}}
			wantErr := isolation != "" && isolation != IsolationRestricted
			err := spec.Validate()
			w, newErr := New("security", spec)
			if wantErr {
				if err == nil || newErr == nil || w != nil || !strings.Contains(err.Error(), "unsupported security isolation") {
					t.Fatalf("unsupported intent accepted: validate=%v new=%v workload=%v", err, newErr, w)
				}
				return
			}
			if err != nil || newErr != nil || w.Spec().Security != spec.Security {
				t.Fatalf("intent not preserved: validate=%v new=%v workload=%v", err, newErr, w)
			}
			// Intent is a value: changing the caller's Spec or a returned copy
			// cannot remove the requirement stored in the Workload.
			spec.Security.Isolation = "changed"
			copy := w.Spec()
			copy.Security.Isolation = "changed"
			if w.Spec().Security.Isolation != isolation {
				t.Fatal("workload security intent was mutable")
			}
		})
	}
}

func TestWorkspaceIntent(t *testing.T) {
	for _, mode := range []WorkspaceAccess{WorkspaceNone, WorkspaceReadOnly, WorkspaceReadWrite} {
		intent := SecuritySpec{Isolation: IsolationRestricted, Workspace: mode, WorkspaceID: "ws-test"}
		w, err := New("run", Spec{Command: "/bin/sh", Security: intent})
		if err != nil || w.Spec().Security != intent {
			t.Fatalf("workspace %s: %v", mode, err)
		}
	}
	for _, intent := range []SecuritySpec{
		{Workspace: WorkspaceNone, WorkspaceID: "ws-test"},
		{Isolation: IsolationRestricted, WorkspaceID: "ws-test"},
		{Isolation: IsolationRestricted, Workspace: WorkspaceNone},
		{Isolation: IsolationRestricted, Workspace: WorkspaceReadOnly, WorkspaceID: "/host/path"},
		{Isolation: IsolationRestricted, Workspace: "write", WorkspaceID: "ws-test"},
	} {
		if _, err := New("run", Spec{Command: "/bin/sh", Security: intent}); err == nil {
			t.Fatalf("accepted %+v", intent)
		}
	}
}
