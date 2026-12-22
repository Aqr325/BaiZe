package server

import (
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
)

// llmProbeReq is the body of POST /api/llm/probe. Give profile_id to probe a
// saved channel, or inline fields to probe an unsaved one. Inline values win
// over the saved profile's (so a user can test a edited key before saving).
type llmProbeReq struct {
	ProfileID       *int64 `json:"profile_id"`
	Provider        string `json:"provider"`
	Model           string `json:"model"`
	BaseURL         string `json:"base_url"`
	Proxy           string `json:"proxy"`
	APIKey          string `json:"api_key"`
	ThinkingType    string `json:"thinking_type"`
	ReasoningEffort string `json:"reasoning_effort"`
	Streaming       *bool  `json:"streaming"`
}

// probeLLM verifies an LLM backend is a real model rather than a fixed-answer
// decoy. A plain connection test (POST /api/llm/test) only proves the endpoint
// replies — a honeypot that answers "OK" passes that. This endpoint sends a
// random challenge the model must transform, which a pre-programmed decoy
// cannot answer. Unit 42's 2026-12 report showed an ARTEX operation feeding
// 616 real agent prompts to just such a decoy after it passed a similar check.
//
// The endpoint is explicitly user-triggered: probing costs a small number of
// tokens and is not run on every task. Verdict is genuine / suspicious /
// unreachable; only "genuine" means the backend answered the random challenge.
func (s *Server) probeLLM(w http.ResponseWriter, r *http.Request) {
	var req llmProbeReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}

	var cfg agent.Config
	var ok bool
	if req.ProfileID != nil {
		cfg, ok = s.loadProfileConfig(*req.ProfileID)
		if !ok {
			writeErr(w, 400, "配置不存在或不可用")
			return
		}
		// Inline overrides let the user probe an edited-but-unsaved key/URL.
		if strings.TrimSpace(req.Provider) != "" {
			cfg = agent.ConfigFrom(req.Provider, firstNonEmpty(req.Model, cfg.Model),
				firstNonEmpty(req.BaseURL, cfg.BaseURL), firstNonEmpty(req.APIKey, cfg.APIKey),
				firstNonEmpty(req.Proxy, cfg.Proxy))
		} else {
			if v := strings.TrimSpace(req.APIKey); v != "" {
				cfg.APIKey = v
			}
			if v := strings.TrimSpace(req.BaseURL); v != "" {
				cfg.BaseURL = v
			}
			if v := strings.TrimSpace(req.Model); v != "" {
				cfg.Model = v
			}
		}
		if v := strings.TrimSpace(req.ThinkingType); v != "" {
			cfg.ThinkingType = v
		}
		if v := strings.TrimSpace(req.ReasoningEffort); v != "" {
			cfg.ReasoningEffort = v
		}
		if req.Streaming != nil {
			cfg.Stream = *req.Streaming
		}
	} else {
		cfg = agent.ConfigFrom(req.Provider, req.Model, req.BaseURL, req.APIKey, req.Proxy)
		cfg.ThinkingType = req.ThinkingType
		cfg.ReasoningEffort = req.ReasoningEffort
		if req.Streaming != nil {
			cfg.Stream = *req.Streaming
		}
		if cfg.APIKey == "" {
			s.cfgMu.Lock()
			cfg.APIKey = s.llmCfg.APIKey
			s.cfgMu.Unlock()
		}
	}

	if cfg.APIKey == "" {
		writeErr(w, 400, "未提供 API Key")
		return
	}

	start := time.Now()
	verdict, detail := agent.ProbeBackend(r.Context(), cfg, 30*time.Second)
	lat := time.Since(start)

	// Audit trail: record the verdict without ever logging the key or the URL's
	// userinfo. A "suspicious" verdict is the security-relevant one.
	log.Printf("[llmprobe] 后端 %q 校验=%s 耗时=%s 详情=%s", cfg.Model, verdict, lat, detail)

	writeJSON(w, 200, map[string]any{
		"ok":         verdict == "genuine",
		"verdict":    verdict,
		"detail":     detail,
		"latency_ms": lat.Milliseconds(),
		"model":      cfg.Model,
	})
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
