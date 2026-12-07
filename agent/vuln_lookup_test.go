package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func callVulnLookup(t *testing.T, in string) string {
	t.Helper()
	tool := (&ToolSet{}).vulnLookup() // no AssetStore → offline KEV layer only
	res, err := tool.Call(context.Background(), json.RawMessage(in), nil)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if res.IsError {
		t.Fatalf("unexpected tool error: %s", res.Flatten())
	}
	return res.Flatten()
}

func TestVulnLookupExactCVE(t *testing.T) {
	out := callVulnLookup(t, `{"query":"CVE-2021-44228"}`)
	for _, want := range []string{"CVE-2021-44228", "log4", "offline-kev", "CISA"} {
		if !strings.Contains(strings.ToLower(out), strings.ToLower(want)) {
			t.Errorf("output missing %q: %s", want, out)
		}
	}
}

func TestVulnLookupKeyword(t *testing.T) {
	out := callVulnLookup(t, `{"query":"apache log4j","limit":3}`)
	if !strings.Contains(strings.ToLower(out), "cve-2021-44228") {
		t.Errorf("log4j query should surface CVE-2021-44228: %s", out)
	}
	if !strings.Contains(out, `"total"`) {
		t.Errorf("output lacks total: %s", out)
	}
}

func TestVulnLookupLayerOfflineAndEmpty(t *testing.T) {
	out := callVulnLookup(t, `{"query":"spring4shell","layer":"offline"}`)
	if !strings.Contains(out, "live_total") {
		t.Errorf("offline layer should still report live_total: %s", out)
	}
	empty := callVulnLookup(t, `{"query":"no-such-product-zzzqqq"}`)
	if !strings.Contains(empty, "guidance") || !strings.Contains(empty, "knowledge_lookup") {
		t.Errorf("empty result should route agent to knowledge_lookup: %s", empty)
	}
}

func TestVulnLookupErrors(t *testing.T) {
	tool := (&ToolSet{}).vulnLookup()
	for _, in := range []string{`{`, `{"query":"  "}`, `{"query":"x","layer":"bogus"}`} {
		res, err := tool.Call(context.Background(), json.RawMessage(in), nil)
		if err != nil {
			t.Fatalf("call %s: %v", in, err)
		}
		if !res.IsError {
			t.Fatalf("input %s should be an error, got %s", in, res.Flatten())
		}
	}
}

func TestVulnLookupToolReadOnly(t *testing.T) {
	tool := (&ToolSet{}).vulnLookup()
	if tool.Name() != "vuln_lookup" || !tool.IsReadOnly(nil) {
		t.Fatalf("vuln_lookup should be a read-only tool named vuln_lookup")
	}
}

func TestVulnAndKnowledgeToolsAreBoundToAgents(t *testing.T) {
	ts := &ToolSet{}
	checks := map[string][]actool.CoreTool{
		"worker":    ts.WorkerTools(),
		"planner":   ts.PlannerTools(),
		"mainagent": ts.MainAgentTools(),
	}
	for agent, tools := range checks {
		seen := map[string]bool{}
		for _, tool := range tools {
			seen[tool.Name()] = true
		}
		for _, name := range []string{"vuln_lookup", "knowledge_lookup"} {
			if !seen[name] {
				t.Errorf("%s missing %s", agent, name)
			}
		}
	}
	// Catalog seeds must carry them so the tools table binds them on startup.
	seeds := BuiltinToolSeeds()
	want := map[string]bool{"vuln_lookup": false, "knowledge_lookup": false}
	for _, s := range seeds {
		if _, ok := want[s.Key]; ok {
			want[s.Key] = true
			if len(s.Agents) == 0 {
				t.Errorf("seed %s has no agent binding", s.Key)
			}
		}
	}
	for key, ok := range want {
		if !ok {
			t.Errorf("%s missing from BuiltinToolSeeds", key)
		}
	}
}
