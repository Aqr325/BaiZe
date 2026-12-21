// Package main 是白泽的 RHG/春秋杯比赛驱动（cmd/arena）。
// 流程：取题 → 下发靶场 → 交给白泽渗透 → 多源提取 flag → 提交 → 释放配额。
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Baize 是白泽 HTTP API 客户端。arena 通过它创建渗透任务、轮询状态、
// 回收结果，不侵入白泽内部结构。
type Baize struct {
	base  string
	token string
	hc    *http.Client
}

// NewBaize 构造白泽客户端；base 例如 http://127.0.0.1:8787。
func NewBaize(base string) *Baize {
	return &Baize{
		base: strings.TrimRight(base, "/"),
		hc:   &http.Client{Timeout: 60 * time.Second},
	}
}

// Auth 完成白泽认证：status 检查是否已初始化，未初始化则 init 设密码，
// 最后 login 拿 JWT token。username 为空时用默认 "ARTEX"。
// 认证失败返回错误；成功后本客户端所有请求自动携带 Bearer token。
func (b *Baize) Auth(ctx context.Context, username, password string) error {
	if username == "" {
		username = "ARTEX"
	}
	if password == "" {
		return fmt.Errorf("白泽管理员密码不能为空（-baize-pass 或 BAIZE_ADMIN_PASSWORD）")
	}
	var st struct {
		Initialized bool `json:"initialized"`
	}
	if _, err := b.do(ctx, "GET", "/api/auth/status", "", false, &st); err != nil {
		return fmt.Errorf("白泽认证状态查询失败: %w", err)
	}
	if !st.Initialized {
		body := fmt.Sprintf(`{"password":%s}`, mustJSONString(password))
		// init 并发时可能已由他人设置（403 password_already_set），忽略后继续 login。
		if _, err := b.do(ctx, "POST", "/api/auth/init", body, false, nil); err != nil &&
			!strings.Contains(err.Error(), "password_already_set") {
			return fmt.Errorf("白泽初始化密码失败: %w", err)
		}
	}
	var lr struct {
		Token string `json:"token"`
	}
	body := fmt.Sprintf(`{"username":%s,"password":%s}`, mustJSONString(username), mustJSONString(password))
	if _, err := b.do(ctx, "POST", "/api/auth/login", body, false, &lr); err != nil {
		return fmt.Errorf("白泽登录失败: %w", err)
	}
	if lr.Token == "" {
		return fmt.Errorf("白泽登录成功但未返回 token")
	}
	b.token = lr.Token
	return nil
}

// mustJSONString 将字符串编码为 JSON 字符串字面量（含引号）。
func mustJSONString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// do 发送一次 HTTP 请求。useAuth 为真时携带 Bearer token。
// out 非空时按 JSON 解码响应体。
func (b *Baize) do(ctx context.Context, method, path, body string, useAuth bool, out any) (string, error) {
	var r *http.Request
	var err error
	if body != "" {
		r, err = http.NewRequestWithContext(ctx, method, b.base+path, strings.NewReader(body))
		if err != nil {
			return "", err
		}
		r.Header.Set("Content-Type", "application/json")
	} else {
		r, err = http.NewRequestWithContext(ctx, method, b.base+path, nil)
		if err != nil {
			return "", err
		}
	}
	if useAuth && b.token != "" {
		r.Header.Set("Authorization", "Bearer "+b.token)
	}
	resp, err := b.hc.Do(r)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("白泽 %s %s 返回 %d: %s", method, path, resp.StatusCode, clip(string(raw), 300))
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return "", fmt.Errorf("解析白泽 %s 响应失败: %w", path, err)
		}
	}
	return string(raw), nil
}

// FindingSeverity 是白泽任务 DTO 的 findings 计数投影（按严重度分档）。
type FindingSeverity struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

// Total 返回全部严重度合计。
func (f FindingSeverity) Total() int { return f.Critical + f.High + f.Medium + f.Low }

// Task 是白泽任务 DTO 的最小投影。
type Task struct {
	ID          string          `json:"id"`
	Status      string          `json:"status"` // created|running|paused|done|failed
	Description string          `json:"description"`
	Goal        string          `json:"goal"`
	Findings    FindingSeverity `json:"findings"`
}

// CreateTaskReq 是 POST /api/tasks 的请求体投影。
type CreateTaskReq struct {
	Description     string `json:"description"`
	Goal            string `json:"goal"`
	TimeoutSeconds  int    `json:"timeout_seconds,omitempty"`
	WorkerCount     int    `json:"worker_count,omitempty"`
	SeedFirstIntent *bool  `json:"seed_first_intent,omitempty"`
	CoverageEnabled *bool  `json:"coverage_enabled,omitempty"`
	LLMProfileID    *int64 `json:"llm_profile_id,omitempty"` // 指定白泽 LLM 配置；0/空=用激活配置
}

// CreateTask 创建并启动一个白泽任务，返回任务 ID。
func (b *Baize) CreateTask(ctx context.Context, req CreateTaskReq) (string, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return "", fmt.Errorf("序列化创建任务请求失败: %w", err)
	}
	var t Task
	if _, err := b.do(ctx, "POST", "/api/tasks", string(body), true, &t); err != nil {
		return "", err
	}
	return t.ID, nil
}

// GetTask 读取任务状态。
func (b *Baize) GetTask(ctx context.Context, id string) (Task, error) {
	var t Task
	_, err := b.do(ctx, "GET", "/api/tasks/"+url.PathEscape(id), "", true, &t)
	return t, err
}

// RawTaskJSON 返回任务 DTO 的原始 JSON 文本（用于 flag 多源扫描）。
func (b *Baize) RawTaskJSON(ctx context.Context, id string) (string, error) {
	return b.do(ctx, "GET", "/api/tasks/"+url.PathEscape(id), "", true, nil)
}

// WaitTask 轮询至任务 done/failed 或超时。返回最终任务与是否完成。
func (b *Baize) WaitTask(ctx context.Context, id string, poll, maxWait time.Duration) (Task, error) {
	deadline := time.Now().Add(maxWait)
	for {
		t, err := b.GetTask(ctx, id)
		if err != nil {
			return t, err
		}
		switch t.Status {
		case "done", "failed":
			return t, nil
		}
		if time.Now().After(deadline) {
			return t, fmt.Errorf("等待白泽任务 %s 超时（当前状态 %s）", id, t.Status)
		}
		select {
		case <-ctx.Done():
			return t, ctx.Err()
		case <-time.After(poll):
		}
	}
}

// FindingsJSON 拉取任务的 finding 列表原始 JSON（flag 最可能的藏身处）。
func (b *Baize) FindingsJSON(ctx context.Context, id string) (string, error) {
	return b.do(ctx, "GET", "/api/exploration/findings?task="+url.QueryEscape(id)+"&page=1&limit=200", "", true, nil)
}

// ReportText 拉取任务的 Markdown 渗透报告（含逐条漏洞与修复建议）。
func (b *Baize) ReportText(ctx context.Context, id string) (string, error) {
	return b.do(ctx, "GET", "/api/pentest-report?task="+url.QueryEscape(id)+"&format=md", "", true, nil)
}

// ---------------------------------------------------------------------------
// LLM 自举与链路自检
// ---------------------------------------------------------------------------

// LLMStatus 是 GET /api/llm 的响应投影。
type LLMStatus struct {
	Configured bool   `json:"configured"`
	Provider   string `json:"provider"`
	Model      string `json:"model"`
	BaseURL    string `json:"base_url"`
	KeySet     bool   `json:"key_set"`
}

// LLMConfigured 查询白泽引擎是否已配置 LLM（未配置时 engine idle）。
func (b *Baize) LLMConfigured(ctx context.Context) (LLMStatus, error) {
	var st LLMStatus
	_, err := b.do(ctx, "GET", "/api/llm", "", true, &st)
	return st, err
}

// SetupLLM 用 POST /api/llm 配置 LLM（白泽会持久化为激活 profile 并热加载引擎）。
func (b *Baize) SetupLLM(ctx context.Context, provider, model, baseURL, apiKey string) error {
	body, err := json.Marshal(map[string]string{
		"provider": provider,
		"model":    model,
		"base_url": baseURL,
		"api_key":  apiKey,
	})
	if err != nil {
		return fmt.Errorf("序列化 LLM 配置失败: %w", err)
	}
	_, err = b.do(ctx, "POST", "/api/llm", string(body), true, nil)
	return err
}

// PauseTask 暂停白泽任务（释放 worker，避免挤占正式解题并发）。
func (b *Baize) PauseTask(ctx context.Context, taskID string) error {
	body := fmt.Sprintf(`{"task_ids":[%s],"action":"pause"}`, mustJSONString(taskID))
	_, err := b.do(ctx, "POST", "/api/tasks/control/batch", body, true, nil)
	return err
}

// VerifyLLM 端到端验证白泽 LLM 链路：建一个 [targetless] 自检任务，轮询
// findings 计数。有 finding 即链路可用；超时或终态视为失败。无论结果如何都
// 暂停自检任务。返回 (是否可用, 错误)。
func (b *Baize) VerifyLLM(ctx context.Context, wait time.Duration) (bool, error) {
	seed := true
	off := false
	taskID, err := b.CreateTask(ctx, CreateTaskReq{
		Description: "LLM 链路自检：目标 http://127.0.0.1:9 ，无需真实渗透。",
		Goal: "这是链路自检。请直接调用漏洞登记工具登记一条漏洞：标题写 " +
			"flag，payload 与证据字段都原样写 OK。登记成功即视为完成。[targetless]",
		TimeoutSeconds:  900,
		SeedFirstIntent: &seed,
		CoverageEnabled: &off,
	})
	if err != nil {
		return false, fmt.Errorf("建 LLM 自检任务失败: %w", err)
	}
	defer func() { _ = b.PauseTask(ctx, taskID) }()
	deadline := time.Now().Add(wait)
	for {
		t, err := b.GetTask(ctx, taskID)
		if err == nil {
			if t.Findings.Total() > 0 {
				return true, nil
			}
			switch t.Status {
			case "done", "failed", "timeout", "paused":
				return false, nil
			}
		}
		if time.Now().After(deadline) {
			return false, nil
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(8 * time.Second):
		}
	}
}

// ---------------------------------------------------------------------------
// flag 多源提取
// ---------------------------------------------------------------------------

// flagPatterns 按优先级排列。前几个是常见 CTF 前缀，最后一个是通用兜底。
// 通用兜底会带假阳性，但平台 flag 判定幂等（答错不计分、可重复提交），
// 因此多提交候选是安全的，命中即计分。
var flagPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)flag\s*\{([^{}\n]{2,200})\}`),
	regexp.MustCompile(`(?i)(?:rhg|ctf|ichunqiu|qjctf|key|secret)\s*\{([^{}\n]{2,200})\}`),
	// 通用兜底：小写/数字前缀 + {内容}。排除含引号/反斜杠/中文的高噪声串。
	regexp.MustCompile(`(?i)\b[A-Za-z0-9_]{2,16}\{[^\s{}\n"'\\]{4,200}\}`),
}

// ExtractFlags 在给定文本源中按优先级扫描候选 flag（完整串，含前后缀），
// 去重并保持优先级顺序。
func ExtractFlags(sources ...string) []string {
	var (
		order []string
		seen  = map[string]bool{}
	)
	for _, pat := range flagPatterns {
		for _, src := range sources {
			if src == "" {
				continue
			}
			for _, m := range pat.FindAllString(src, -1) {
				c := normalizeFlag(m)
				if c == "" || seen[c] {
					continue
				}
				seen[c] = true
				order = append(order, c)
			}
		}
	}
	return order
}

// normalizeFlag 清理候选 flag：去首尾空白/引号，去掉 flag 前缀里的空格。
func normalizeFlag(s string) string {
	s = strings.TrimSpace(s)
	s = strings.Trim(s, "\"'`")
	s = strings.ReplaceAll(s, " {", "{")
	if len(s) < 6 || len(s) > 260 {
		return ""
	}
	// 必须含 { }
	if !strings.Contains(s, "{") || !strings.Contains(s, "}") {
		return ""
	}
	return s
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
