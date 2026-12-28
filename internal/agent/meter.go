package agent

import (
	"fmt"
	"math"
	"time"

	"github.com/Oreki0504/AgentGuard/internal/modelgateway"
)

// No trusted pricing table ships with the MVP. Cost remains unknown.
// A nil usage means that no dispatch supplied complete token counts. A
// partial usage contains only the sum of known counts.
type Meter struct {
	Turns                uint64              `json:"turns"`
	MaxTurns             uint64              `json:"max_turns"`
	ShellCalls           uint64              `json:"shell_calls"`
	MaxShellCalls        uint64              `json:"max_shell_calls,omitempty"`
	Elapsed              time.Duration       `json:"elapsed_ns"`
	Remaining            time.Duration       `json:"remaining_ns"`
	EstimatedInputTokens int                 `json:"estimated_input_tokens,omitempty"`
	ContextWindow        int                 `json:"context_window,omitempty"`
	Usage                *modelgateway.Usage `json:"usage"`
	UsagePartial         bool                `json:"usage_partial"`
	EstimatedCostUSD     *float64            `json:"estimated_cost_usd"`
}

func (m *Meter) sample(start, deadline time.Time) {
	now := time.Now()
	m.Elapsed = max(0, now.Sub(start))
	m.Remaining = max(0, deadline.Sub(now))
}

func (m *Meter) add(u *modelgateway.Usage) {
	if u == nil {
		m.UsagePartial = true
		return
	}
	if m.Usage == nil {
		m.Usage = new(modelgateway.Usage)
	}
	if u.InputTokens > math.MaxInt64-m.Usage.InputTokens || u.OutputTokens > math.MaxInt64-m.Usage.OutputTokens {
		m.UsagePartial = true
		return
	}
	m.Usage.InputTokens += u.InputTokens
	m.Usage.OutputTokens += u.OutputTokens
}

// next samples the pending turn for the prompt. Never charge or alter the
// report here. The gateway charges only actual dispatches.
func (m Meter) next() string {
	shell := fmt.Sprintf("%d admitted (uncapped)", m.ShellCalls)
	if m.MaxShellCalls != 0 {
		shell = fmt.Sprintf("%d/%d (%d remaining)", m.ShellCalls, m.MaxShellCalls, m.MaxShellCalls-m.ShellCalls)
	}
	usage := "unknown"
	if m.Usage != nil {
		usage = fmt.Sprintf("%d input / %d output tokens", m.Usage.InputTokens, m.Usage.OutputTokens)
	}
	if m.UsagePartial {
		usage += " (partial)"
	}
	size := "unknown"
	if m.EstimatedInputTokens > 0 {
		size = fmt.Sprintf("~%d tokens (estimated)", m.EstimatedInputTokens)
		if m.ContextWindow > 0 {
			size += fmt.Sprintf(" of %d (~%.1f%%)", m.ContextWindow, 100*float64(m.EstimatedInputTokens)/float64(m.ContextWindow))
		}
	}
	return fmt.Sprintf("Task meter: Turn %d/%d · %d later turns · Shell %s · Elapsed %s · Remaining %s · Context %s · Prior usage %s · Cost unknown",
		m.Turns+1, m.MaxTurns, m.MaxTurns-m.Turns-1, shell, m.Elapsed.Truncate(time.Millisecond), m.Remaining.Truncate(time.Millisecond), size, usage)
}
