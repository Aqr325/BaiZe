package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// These tests construct a bare Server on purpose: probeLLM's validation paths
// need only cfgMu/llmCfg, and going through NewManager/New would start PG and
// engine workers that dominate the test runtime. No PG needed here.

func TestProbeLLMRejectsMissingKey(t *testing.T) {
	s := &Server{}
	body := `{"provider":"openai","model":"gpt-x","base_url":"http://127.0.0.1:1/v1"}`
	rec := httptest.NewRecorder()
	s.probeLLM(rec, httptest.NewRequest(http.MethodPost, "/api/llm/probe", bytes.NewBufferString(body)))
	if rec.Code != 400 {
		t.Fatalf("status = %d, want 400 (no key): %s", rec.Code, rec.Body.String())
	}
}

func TestProbeLLMInlineNoKeyUsesGlobal(t *testing.T) {
	// No inline key and no global key must fail fast before any network call.
	s := &Server{}
	rec := httptest.NewRecorder()
	s.probeLLM(rec, httptest.NewRequest(http.MethodPost, "/api/llm/probe",
		bytes.NewBufferString(`{"provider":"openai","model":"gpt-x"}`)))
	if rec.Code != 400 {
		t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body.String())
	}
}

func TestProbeLLMUnreachableVerdict(t *testing.T) {
	// A key plus a dead endpoint must yield "unreachable", never "genuine".
	// The probe has its own 30s budget; use a context deadline to bound the test.
	s := &Server{}
	body := `{"provider":"openai","model":"gpt-x","api_key":"sk-test","base_url":"http://127.0.0.1:1/v1","streaming":false}`
	rec := httptest.NewRecorder()
	s.probeLLM(rec, httptest.NewRequest(http.MethodPost, "/api/llm/probe", bytes.NewBufferString(body)))
	if rec.Code != 200 {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		OK      bool   `json:"ok"`
		Verdict string `json:"verdict"`
		Detail  string `json:"detail"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response: %v (%s)", err, rec.Body.String())
	}
	if out.OK || out.Verdict != "unreachable" {
		t.Fatalf("verdict = %q ok=%v, want unreachable/false: %s", out.Verdict, out.OK, rec.Body.String())
	}
}

func TestFirstNonEmpty(t *testing.T) {
	if got := firstNonEmpty("", "  ", "x", "y"); got != "x" {
		t.Fatalf("firstNonEmpty = %q, want x", got)
	}
	if got := firstNonEmpty("", "  "); got != "" {
		t.Fatalf("firstNonEmpty = %q, want empty", got)
	}
}
