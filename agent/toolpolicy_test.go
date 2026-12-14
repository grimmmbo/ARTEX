package agent

import (
	"os"
	"testing"
)

var osUnsetenv = os.Unsetenv

func TestToolDisabledDefaults(t *testing.T) {
	t.Setenv("ARTEX_DISABLED_TOOLS", "")
	// Setenv to "" counts as set: nothing disabled.
	if toolDisabled("worker", "Bash") {
		t.Fatal("explicit empty list must disable nothing")
	}
}

func TestToolDisabledDenyByDefault(t *testing.T) {
	// Unset the variable for this test (t.Setenv restores it afterwards).
	t.Setenv("ARTEX_DISABLED_TOOLS", "x")
	_ = unsetEnv(t, "ARTEX_DISABLED_TOOLS")
	for _, n := range []string{"Bash", "WebFetch", "Read", "Write", "Edit",
		"MultiEdit", "LS", "Glob", "Grep", "sleep", "Sleep", "shell_open",
		"shell_close", "TaskOutput", "Monitor", "ghidra_status",
		"ghidra_analyze", "ghidra_job", "ghidra_functions", "ghidra_decompile",
		"ghidra_strings", "ghidra_attack_surface", "ingest_bbot",
		"ingest_scan_output"} {
		if !toolDisabled("worker", n) {
			t.Errorf("%s must be denied by default", n)
		}
	}
	if toolDisabled("worker", "insert_assets") {
		t.Error("domain tools must stay")
	}
}

func TestToolDisabledPerAgent(t *testing.T) {
	t.Setenv("ARTEX_DISABLED_TOOLS", "worker:Bash, Grep")
	if !toolDisabled("worker", "Bash") || toolDisabled("planner", "Bash") {
		t.Error("agent-qualified entry must apply to that agent only")
	}
	if !toolDisabled("planner", "Grep") {
		t.Error("bare entry applies to every agent")
	}
}

func unsetEnv(t *testing.T, k string) error {
	t.Helper()
	return osUnsetenv(k)
}
