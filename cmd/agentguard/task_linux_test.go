package main

import (
	"strings"
	"testing"
)

func TestModelsRequiresExplicitChatGPTAccount(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	for _, args := range [][]string{
		{"models"}, {"models", "--auth", "api-key"}, {"models", "--auth", "chatgpt", "--endpoint", "secret"},
		{"models", "--auth", "chatgpt"},
	} {
		h := newHarness(t, hostWithMemory(2))
		h.environ["OPENAI_API_KEY"] = "secret"
		want := exitUsage
		if len(args) == 3 && args[2] == "chatgpt" {
			want = 1
		}
		if code := run(args, h.deps); code != want || h.out.Len() != 0 || strings.Contains(h.err.String(), "secret") ||
			h.host.calls != 0 || want == 1 && !strings.Contains(h.err.String(), "sign-in required") {
			t.Fatal(code, h.err.String())
		}
	}
}
