package runtime

import (
	"testing"

	"github.com/Oreki0504/AgentGuard/internal/runtime/sandbox/linux"
	"github.com/Oreki0504/AgentGuard/internal/workload"
)

// Exercise unqualified tool names under the installed Bootstrap filter.
// Absolute-path exec alone does not establish that the shell can search PATH.
func TestOfflineToolsIntegration(t *testing.T) {
	cfg := sandboxIntegrationConfig(t)
	files, err := linux.OfflineFiles()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Sandbox.Files = files
	spec := sandboxSpec("/bin/sh", "-c", `
set -eu
mkdir src
printf 'beta\nalfa\n' > src/data
ls src | grep -qx data
find src -name data | grep -qx src/data
test "$(wc -l < src/data)" -eq 2
test "$(head -n 1 src/data)" = beta
test "$(tail -n 1 src/data)" = alfa
sed 's/alfa/alpha/' src/data > replacement
mv replacement src/data
sort src/data | tr a-z A-Z > result
printf 'ALPHA\nBETA\n' > expected
printf '%s\n' 'diff expected result && cat result' > test.sh
sh test.sh
rm result
test ! -e result
if (printf changed > /bin/cat) 2>/dev/null; then exit 1; fi
`)
	spec.WorkingDir = "/workspace"
	spec.Env = []string{"LC_ALL=C", "PATH=/bin"}
	spec.Security.Isolation = workload.IsolationRestricted
	result, w, _, err := runSandboxIntegration(t, cfg, spec)
	if err != nil || w.State() != workload.StateFinished || result.ExitCode != 0 || result.Stdout != "ALPHA\nBETA\n" || result.Stderr != "" {
		t.Fatalf("offline tools failed: %+v, %v", result, err)
	}
}
