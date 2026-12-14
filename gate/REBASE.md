# Moving this branch to a new upstream tag

The branch `gate/<tag>` is a small commit series on top of an upstream tag. It is
rebased, not merged, so the series stays readable and `git diff <tag>..HEAD`
shows exactly what differs from upstream. Never rebase or force-push a branch
that someone has already run results against: cut a new branch per tag.

Commit series (keep it this small):

1. `agent: deny built-in shell, file, web and background tools by default`
2. `server: send X-Gate-* identity headers on MCP sessions`
3. `gate: ...` the files under `gate/` (compose, Dockerfile, proxy, configure.py, docs)
4. only if the conformance check finds a bypass: a focused fix, with the check that caught it

## Steps

```bash
git remote add upstream https://github.com/BaaRai/ARTEX.git    # once
git fetch upstream --tags
NEW=v0.7.2                                  # the target tag
OLD=v0.7.1                                  # the tag this branch is based on

# 1. What changed upstream, in the places this series touches (read it all, see below)
git diff $OLD..$NEW --stat -- agent/ server/ Dockerfile docker-compose.yml go.mod
git diff $OLD..$NEW -- <each file in the list below>

# 2. New branch, series replayed on top of the new tag
git switch -c gate/$NEW gate/$OLD
git rebase --onto $NEW $OLD            # resolve conflicts; re-read, do not just accept

# 3. Build from source (never a prebuilt image), then the Go tests the series adds
docker build -f gate/Dockerfile -t artex-gate:local .
#    go test ./agent/ ./server/ -run 'ToolDisabled|WithGateHeaders'
#    (six isolation tests fail as root in a container, on stock upstream too)

# 4. Conformance check (gate repo): all checks must pass, goldens must not drift silently
python harness/conformance/run.py --artex ../ARTEX
#    A diff in golden/api_tools.json, api_mcp.json or artex_builtin_tools_by_role.json
#    is a NEW upstream tool or seeded MCP. Decide per item: disable it in
#    gate/configure.py, add it to the default deny list, or accept it into the golden
#    with a sentence in the commit message saying why it is safe.

# 5. Secrets scan over the diff, then push THIS branch only
git diff $NEW..HEAD | grep -nEi 'secret|token|password|api[_-]?key|BEGIN [A-Z ]*PRIVATE' || true
git diff $NEW..HEAD --stat
git push origin gate/$NEW                  # never --force, never the default branch
```

## Files to re-read when they changed upstream

| File | Why |
|---|---|
| `agent/assembly.go` (`AugmentTools`) | the deny list is applied here, after the tools table, tool RAG and finding tools. A new step after it, or an early return before it, is a bypass. |
| `agent/webfetch.go` (`withWebFetch`), and any other `with*` that appends tools after `AugmentTools` (`agent/worker.go`, `planner.go`, `chat.go`) | tools added after the deny list is applied are not covered. Grep for `append(tools` and `CoreTool{` in `agent/` and `server/`. |
| `agent/wrapup.go`, `worker.go` (`wrapupSettlement`) | the wrap-up phase hides schemas only. The check proves removed tools still answer "unknown tool" there. |
| `server/assembly.go` (`wireAgentAugment`, `connectMCP`) | where `withGateHeaders` hooks in. Check that the session is still built per run and that `agent.RunInfoFrom(ctx)` is still filled in. |
| `agent/runinfo.go` | if `RunInfo` gains a goal id, add `X-Gate-Goal` in `server/gateheaders.go` and extend check 4. |
| `go.mod` (`replace ... Norma`) and the SDK's `tool/deferred.go`, `agentcore/agentcore.go`, `tool/shell_session.go`, `tool/task.go` | default tools, background-task and shell tool names, the two `AGENT_CORE_DISABLE_*` switches, and the `<available-deferred-tools>` block that check 1 parses. |
| `server/isolation*.go`, `server/execenv_unix.go` | the start-up self-test fails closed on an SDK variable it does not expect in the engine's environment. This is why the deny list is code and the `AGENT_CORE_*` switches are compose environment, not set from Go. |
| `server/server.go` route table: `/api/mcp`, `/api/tools`, `/api/agents/{key}/visibility`, `/api/auth/*`, `/api/tasks` | `configure.py` is written against these shapes. `configure.py verify` exits 1 on drift. |
| `Dockerfile`, `build.sh` | the pinned builder digests and the build flags that `gate/Dockerfile` copies. Update the digests in `gate/Dockerfile` with them. |
| `docker-compose.yml` | new environment variables, ports, volumes or services. Anything new that opens a path outward must be accounted for in `gate/compose.yml`. |
| Any new outbound code: `grep -rn 'http.Client\|net.Dial\|http.NewRequest\|Transport' --include=*.go` since the last tag | each new component needs an attempt in check 3 and a line in the egress table. |
| New agent keys (`GET /api/agents`) | add them to `ROLES` (if they can call MCP tools) or `NO_MCP_AGENTS` in `configure.py`, and to the golden. |

## What the conformance check cannot tell you

Real model behaviour, the web UI, concurrent workers. See the `not_verified`
list in the result file.
