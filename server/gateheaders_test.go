package server

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestWithGateHeaders(t *testing.T) {
	orig := &db.MCPServer{Env: json.RawMessage(`{"Authorization":"Bearer t"}`)}
	cases := []struct {
		name string
		ri   agent.RunInfo
		run  string
	}{
		{"worker", agent.RunInfo{TaskID: 4, ExplorationID: 4, IntentID: 11}, "intent-11"},
		{"planner", agent.RunInfo{TaskID: 4, ExplorationID: 4}, ""},
		{"chat", agent.RunInfo{SessionID: "conv-9"}, "conv-9"},
	}
	for _, c := range cases {
		ctx := agent.WithRunInfo(context.Background(), c.ri)
		got := jsonStrMap(withGateHeaders(ctx, c.name, orig).Env)
		if got["Authorization"] != "Bearer t" {
			t.Errorf("%s: existing header lost", c.name)
		}
		if got["X-Gate-Agent"] != c.name || got["X-Gate-Run"] != c.run {
			t.Errorf("%s: got %v", c.name, got)
		}
		if _, ok := got["X-Gate-Goal"]; ok {
			t.Errorf("%s: goal header must not be sent", c.name)
		}
	}
	if string(orig.Env) != `{"Authorization":"Bearer t"}` {
		t.Error("stored server row was modified")
	}
}
