package server

import "os"

// Upstream tests exercise the stock tool set (Bash, WebFetch, ...). The fork's
// deny-by-default policy is covered by agent/toolpolicy_test.go, so the rest of
// the tests run with an explicit empty deny list.
func init() { _ = os.Setenv("ARTEX_DISABLED_TOOLS", "") }
