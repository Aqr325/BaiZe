package agent

import (
	"strings"
	"testing"
)

func TestRenderSystemOverrideAndFallback(t *testing.T) {
	t.Cleanup(func() { SetPromptOverride(nil) })

	// no override → built-in default
	SetPromptOverride(nil)
	if got := renderSystem("planner", "DEFAULT", PlannerVars{Goal: "g"}); got != "DEFAULT" {
		t.Fatalf("no override should give default, got %q", got)
	}

	// override → rendered with vars
	SetPromptOverride(func(k string) (string, bool) {
		if k == "planner" {
			return "目标:{{.Goal}} 范围:{{.Scope}}", true
		}
		return "", false
	})
	if got := renderSystem("planner", "DEFAULT", PlannerVars{Goal: "拿下X", Scope: "*.x.com"}); got != "目标:拿下X 范围:*.x.com" {
		t.Fatalf("override render: %q", got)
	}

	// override referencing a non-catalog var → execution error → fallback to default
	SetPromptOverride(func(k string) (string, bool) { return "{{.NotInCatalog}}", true })
	if got := renderSystem("planner", "DEFAULT", PlannerVars{Goal: "x"}); got != "DEFAULT" {
		t.Fatalf("bad var should fall back to default, got %q", got)
	}

	// full plannerSystem path: DB body [A] is honored, then the code-owned tail
	// [C] (中间产物输出规约) is ALWAYS appended — editing the body can't drop it.
	SetPromptOverride(func(k string) (string, bool) { return "PLANNER {{.Goal}}", true })
	got := plannerSystem("拿下X", "/data", "/data", 0)
	if !strings.HasPrefix(got, "PLANNER 拿下X") {
		t.Fatalf("plannerSystem body not honored: %q", got)
	}
	if !strings.Contains(got, "中间产物输出规约") || !strings.Contains(got, "/data") {
		t.Fatalf("plannerSystem missing code-owned artifact tail: %q", got)
	}

	// worker dual-text via {{if .ProxyAddr}} in a user template, plus the code tail:
	// [B] trafficTool present only when RECORDING (caCert set — the MITM is on, so
	// the traffic_* tools exist), [C] artifact spec always present. The trafficTool
	// block is gated on the CA (arg 2), NOT on ProxyAddr — a global egress proxy
	// with capture off routes traffic but records nothing.
	SetPromptOverride(func(k string) (string, bool) {
		return "{{if .ProxyAddr}}走代理 {{.ProxyAddr}}{{else}}手动{{end}}", true
	})
	recording := workerSystem("127.0.0.1:8080", "/ca.pem", "/data", "/data", 0)
	if !strings.HasPrefix(recording, "走代理 127.0.0.1:8080") {
		t.Fatalf("worker proxy branch body: %q", recording)
	}
	if !strings.Contains(recording, "traffic_search") {
		t.Fatalf("worker while recording should inject trafficTool: %q", recording)
	}
	if strings.Contains(recording, "traffic_refs") {
		t.Fatalf("worker bypassed shared optional evidence policy: %q", recording)
	}
	if !strings.Contains(recording, "中间产物输出规约") {
		t.Fatalf("worker missing artifact tail: %q", recording)
	}
	// Egress proxy set but capture OFF (no CA): the ProxyAddr template branch still
	// renders, but the trafficTool block must NOT — those tools are not registered.
	egressOnly := workerSystem("127.0.0.1:8080", "", "/data", "/data", 0)
	if !strings.HasPrefix(egressOnly, "走代理 127.0.0.1:8080") {
		t.Fatalf("worker egress-only branch body: %q", egressOnly)
	}
	if strings.Contains(egressOnly, "traffic_search") {
		t.Fatalf("worker without recording must NOT inject trafficTool: %q", egressOnly)
	}
	noProxy := workerSystem("", "", "/data", "/data", 0)
	if !strings.HasPrefix(noProxy, "手动") {
		t.Fatalf("worker no-proxy branch body: %q", noProxy)
	}
	if strings.Contains(noProxy, "traffic_search") {
		t.Fatalf("worker without proxy must NOT inject trafficTool: %q", noProxy)
	}
}

// TestVulnIntelPromptBlockIsCodeOwned verifies the vulnerability-library
// discipline is appended even when a user edits the DB-stored prompt body —
// otherwise the new vuln_lookup/knowledge_lookup tools would stay dormant.
func TestVulnIntelPromptBlockIsCodeOwned(t *testing.T) {
	t.Cleanup(func() { SetPromptOverride(nil) })
	SetPromptOverride(func(k string) (string, bool) { return "USER BODY", true })
	for name, sys := range map[string]string{
		"planner":   plannerSystem("g", "/data", "/data", 0),
		"worker":    workerSystem("", "", "/data", "/data", 0),
		"mainagent": mainAgentSystem("g", "/data", "/data", 0),
		"pentest":   chatSystem("pentest", "/data", "/data"),
	} {
		if !strings.HasPrefix(sys, "USER BODY") {
			t.Errorf("%s: user prompt body not honored: %q", name, sys)
		}
		if !strings.Contains(sys, "漏洞库驱动挖洞") || !strings.Contains(sys, "vuln_lookup") || !strings.Contains(sys, "knowledge_lookup") {
			t.Errorf("%s: code-owned vuln-library block missing: %q", name, sys)
		}
	}
	// A generic chat agent must NOT get the pentest-only block.
	SetPromptOverride(nil)
	if generic := chatSystem("assistant", "/data", "/data"); strings.Contains(generic, "漏洞库驱动挖洞") {
		t.Errorf("generic chat agent should not get the vuln-library block: %q", generic)
	}
}
