package server

import (
	"context"
	"encoding/json"
	"strconv"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// withGateHeaders returns a copy of m whose Env (which the http/sse transports
// send as request headers) also carries the identity of the run that is about
// to open this MCP session: X-Gate-Agent (agent key), X-Gate-Task, X-Gate-Run, X-Gate-Exploration.
// X-Gate-Goal is deliberately not sent: RunInfo carries no goal id (goals are
// graph nodes that intents reach only through anchors, many to many).
// A session is built per planner/worker run, so per-session headers are
// per-run identity. Stdio servers get the same keys as env vars, harmlessly.
// The stored db.MCPServer is not modified.
func withGateHeaders(ctx context.Context, agentKey string, m *db.MCPServer) *db.MCPServer {
	ri := agent.RunInfoFrom(ctx)
	env := jsonStrMap(m.Env)
	env["X-Gate-Agent"] = agentKey
	env["X-Gate-Task"] = strconv.FormatInt(ri.TaskID, 10)
	run := ri.SessionID
	if ri.IntentID != 0 {
		run = "intent-" + strconv.FormatInt(ri.IntentID, 10)
	}
	env["X-Gate-Run"] = run
	env["X-Gate-Exploration"] = strconv.FormatInt(ri.ExplorationID, 10)
	cp := *m
	cp.Env, _ = json.Marshal(env)
	return &cp
}
