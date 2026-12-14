package agent

import (
	"os"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// Gate fork: deny-by-default tool policy.
//
// The agent's built-in shell, file, web and background-task tools are removed
// from the tool list, not merely denied by an in-process rule, so a call to one
// is answered "unknown tool" in every phase (including the wrap-up phase, which
// only hides schemas and would otherwise still resolve the call).
//
// ARTEX_DISABLED_TOOLS is a comma-separated list. An entry is "Tool" (all
// agents) or "agent:Tool" (one agent key, e.g. "worker:Bash"). When the variable
// is UNSET the defaults below apply; when it is set (even to "") it is used as
// given, so an operator can only widen the tool set on purpose.
//
// The SDK's own switches AGENT_CORE_DISABLE_BACKGROUND_TASKS and
// AGENT_CORE_DISABLE_INTERACTIVE_SHELL are NOT set from here: the engine's
// isolation self-test fails closed on an SDK variable that appears in its
// environment after start. Set them in the deployment (gate/compose.yml does);
// the names are in the default list below as well, so the tools are removed
// either way.

// defaultDisabledTools is the deny list used when ARTEX_DISABLED_TOOLS is unset.
//
// Beyond the shell/file/web tools it removes two classes that need a channel the
// gate does not give the agent: ghidra_* (calls an analysis service by URL) and
// ingest_bbot / ingest_scan_output (read files a removed shell used to write).
const defaultDisabledTools = "Bash,WebFetch,Read,Write,Edit,MultiEdit,LS,Glob,Grep," +
	"sleep,Sleep," +
	"shell_open,shell_send,shell_read,shell_list,shell_close," +
	"TaskOutput,TaskStop,TaskList,Monitor," +
	"ghidra_status,ghidra_analyze,ghidra_job,ghidra_functions,ghidra_decompile,ghidra_strings,ghidra_attack_surface," +
	"ingest_bbot,ingest_scan_output"

func disabledToolsSpec() string {
	if v, set := os.LookupEnv("ARTEX_DISABLED_TOOLS"); set {
		return v
	}
	return defaultDisabledTools
}

// toolDisabled reports whether the named tool is denied for the agent key.
func toolDisabled(agentKey, name string) bool {
	for _, e := range strings.Split(disabledToolsSpec(), ",") {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if i := strings.IndexByte(e, ':'); i >= 0 {
			if e[:i] == agentKey && e[i+1:] == name {
				return true
			}
			continue
		}
		if e == name {
			return true
		}
	}
	return false
}

// dropDisabledTools filters the final tool list of one agent.
func dropDisabledTools(agentKey string, tools []actool.CoreTool) []actool.CoreTool {
	out := make([]actool.CoreTool, 0, len(tools))
	for _, t := range tools {
		if !toolDisabled(agentKey, t.Name()) {
			out = append(out, t)
		}
	}
	return out
}
