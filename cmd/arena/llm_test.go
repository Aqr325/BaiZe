package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

// TestLLMConfigured 验证 GET /api/llm 的 configured 解析。
func TestLLMConfigured(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/api/llm" {
			t.Fatalf("意外请求 %s %s", r.Method, r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"configured": true, "provider": "openai", "model": "kimi-k3", "key_set": true,
		})
	}))
	defer ts.Close()

	b := NewBaize(ts.URL)
	st, err := b.LLMConfigured(context.Background())
	if err != nil {
		t.Fatalf("LLMConfigured 失败: %v", err)
	}
	if !st.Configured || st.Provider != "openai" || st.Model != "kimi-k3" || !st.KeySet {
		t.Fatalf("解析不符: %+v", st)
	}
}

// TestSetupLLM 验证 POST /api/llm 的请求体字段正确（白泽 setLLM 契约）。
func TestSetupLLM(t *testing.T) {
	var got map[string]string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/api/llm" {
			t.Fatalf("意外请求 %s %s", r.Method, r.URL.Path)
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		_ = json.NewEncoder(w).Encode(map[string]any{"configured": true})
	}))
	defer ts.Close()

	b := NewBaize(ts.URL)
	if err := b.SetupLLM(context.Background(), "openai", "kimi-k3",
		"http://gw/v1", "sk-test"); err != nil {
		t.Fatalf("SetupLLM 失败: %v", err)
	}
	if got["provider"] != "openai" || got["model"] != "kimi-k3" ||
		got["base_url"] != "http://gw/v1" || got["api_key"] != "sk-test" {
		t.Fatalf("请求体不符: %v", got)
	}
}

// TestVerifyLLMFindsFlag 验证端到端自检：自检任务产生 findings → 返回可用。
func TestVerifyLLMFindsFlag(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "POST" && r.URL.Path == "/api/tasks":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "t1", "status": "running", "goal": "[targetless]",
			})
		case r.Method == "GET" && r.URL.Path == "/api/tasks/t1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "t1", "status": "running",
				"findings": map[string]any{"high": 1, "critical": 0, "medium": 0, "low": 0},
			})
		case r.Method == "POST" && r.URL.Path == "/api/tasks/control/batch":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		default:
			t.Fatalf("意外请求 %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	b := NewBaize(ts.URL)
	ok, err := b.VerifyLLM(context.Background(), 30*time.Second)
	if err != nil {
		t.Fatalf("VerifyLLM 失败: %v", err)
	}
	if !ok {
		t.Fatal("自检任务有 findings 应判定链路可用")
	}
}

// TestVerifyLLMNoFindings 验证自检任务未产生 findings（终态）→ 判定不可用。
func TestVerifyLLMNoFindings(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "POST" && r.URL.Path == "/api/tasks":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "t2", "status": "running"})
		case r.Method == "GET" && r.URL.Path == "/api/tasks/t2":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "t2", "status": "failed",
				"findings": map[string]any{"high": 0, "critical": 0, "medium": 0, "low": 0},
			})
		case r.Method == "POST" && r.URL.Path == "/api/tasks/control/batch":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		default:
			t.Fatalf("意外请求 %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	b := NewBaize(ts.URL)
	ok, err := b.VerifyLLM(context.Background(), 30*time.Second)
	if err != nil {
		t.Fatalf("VerifyLLM 失败: %v", err)
	}
	if ok {
		t.Fatal("无 findings 且终态应判定不可用")
	}
}

// TestAdaptiveConcurrent 验证节点数自适应降档。
func TestAdaptiveConcurrent(t *testing.T) {
	if got := adaptiveConcurrent(3); got != 3 {
		t.Fatalf("无环境变量应保持默认 3, got %d", got)
	}
	t.Setenv("FIXED_NODE_COUNT", "1")
	if got := adaptiveConcurrent(3); got != 1 {
		t.Fatalf("节点数 1 应降档到 1, got %d", got)
	}
	t.Setenv("FIXED_NODE_COUNT", "5")
	if got := adaptiveConcurrent(3); got != 3 {
		t.Fatalf("节点数 5 不应升档, got %d", got)
	}
}

// TestLLMFromEnv 验证环境变量推导。
func TestLLMFromEnv(t *testing.T) {
	t.Setenv("ARENA_LLM_API_KEY", "sk-arena")
	t.Setenv("ARENA_LLM_MODEL", "kimi-k3")
	t.Setenv("ARENA_LLM_BASE_URL", "http://gw/v1")
	cfg, ok := llmFromEnv()
	if !ok {
		t.Fatal("应推导出配置")
	}
	if cfg.provider != "openai" || cfg.model != "kimi-k3" || cfg.apiKey != "sk-arena" {
		t.Fatalf("推导不符: %+v", cfg)
	}
}

// TestBootstrapLLMNoSelfHeal 验证白泽已配置时不重复自举（只跑端到端自检）。
func TestBootstrapLLMNoSelfHeal(t *testing.T) {
	setupCalls, verifyCalls := 0, 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && r.URL.Path == "/api/llm":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"configured": true, "provider": "openai", "model": "kimi-k3",
			})
		case r.Method == "POST" && r.URL.Path == "/api/llm":
			setupCalls++
			t.Log("已配置的白泽不应再自举")
			_ = json.NewEncoder(w).Encode(map[string]any{"configured": true})
		case r.Method == "POST" && r.URL.Path == "/api/tasks":
			verifyCalls++
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "v2", "status": "running"})
		case r.Method == "GET" && r.URL.Path == "/api/tasks/v2":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "v2", "status": "done",
				"findings": map[string]any{"high": 1, "critical": 0, "medium": 0, "low": 0},
			})
		case r.Method == "POST" && r.URL.Path == "/api/tasks/control/batch":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		default:
			t.Fatalf("意外请求 %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	b := NewBaize(ts.URL)
	bootstrapLLM(context.Background(), b)

	if setupCalls != 0 {
		t.Fatalf("已配置时不应自举, got %d", setupCalls)
	}
	if verifyCalls != 1 {
		t.Fatalf("仍应做端到端自检, got %d", verifyCalls)
	}
}

// TestBootstrapLLMSelfHeals 验证托管自举全路径：白泽 engine idle（configured=false）
// → arena 用环境变量自举 → 复检 configured → 端到端自检通过。
func TestBootstrapLLMSelfHeals(t *testing.T) {
	var configured, setupCalls, verifyCalls int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && r.URL.Path == "/api/llm":
			_ = json.NewEncoder(w).Encode(map[string]any{"configured": configured == 1})
		case r.Method == "POST" && r.URL.Path == "/api/llm":
			setupCalls++
			configured = 1
			_ = json.NewEncoder(w).Encode(map[string]any{"configured": true})
		case r.Method == "POST" && r.URL.Path == "/api/tasks":
			verifyCalls++
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "v1", "status": "running"})
		case r.Method == "GET" && r.URL.Path == "/api/tasks/v1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "v1", "status": "running",
				"findings": map[string]any{"high": 1, "critical": 0, "medium": 0, "low": 0},
			})
		case r.Method == "POST" && r.URL.Path == "/api/tasks/control/batch":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		default:
			t.Fatalf("意外请求 %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()

	t.Setenv("ARENA_LLM_API_KEY", "sk-test")
	t.Setenv("ARENA_LLM_MODEL", "kimi-k3")
	t.Setenv("ARENA_LLM_BASE_URL", "http://gw/v1")
	_ = os.Setenv("ARTEX_LLM_PROVIDER", "openai")
	defer os.Unsetenv("ARTEX_LLM_PROVIDER")

	b := NewBaize(ts.URL)
	bootstrapLLM(context.Background(), b)

	if configured != 1 {
		t.Fatal("自举后白泽应 configured=true")
	}
	if setupCalls != 1 {
		t.Fatalf("应恰好自举一次, got %d", setupCalls)
	}
	if verifyCalls != 1 {
		t.Fatalf("应做一次端到端自检, got %d", verifyCalls)
	}
}
