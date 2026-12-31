package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Aqr325/BaiZe/internal/httpidentity"
	"github.com/Aqr325/BaiZe/internal/tlsidentity"
	actool "github.com/Autumn-27/norma/tool"
)

// httpRequest 是一个进程内 HTTP 客户端工具（不 spawn 任何子进程）。
//
// 背景（2026-12-08）：当白泽宿主机上存在"拦截所有派生进程"的沙箱时（如 IDE
// 终端的沙箱中心），Bash 工具里无论 curl/echo 都会以 exit code 5 空输出失败，
// 但 Go 进程内的 net/http 请求完全正常。本工具给 agent 提供一条不依赖 shell
// 子进程的 HTTP 通道，作为 Bash curl 不可靠时的兜底。它同时是通用能力：
// 发 API 请求、提交表单、探测 Web 端点都可直接走它，流量同样受 Task Scope
// Fence 与审批链约束（工具调用照常过 guard hook）。
//
// 安全：默认 15s 超时、响应截断到 256KiB；只走工具声明的代理/直连策略，
// 不读宿主代理环境变量以外的东西（net/http 默认走 ProxyFromEnvironment）。
func (t *ToolSet) httpRequest() actool.CoreTool {
	return writeTool("http_request",
		"Send an HTTP(S) request IN-PROCESS (no shell, no subprocess). Use this instead of Bash+curl when the shell is unavailable or unreliable (e.g. every Bash command fails with exit code 5 / empty output). Supports arbitrary methods, headers and body — use it for POST XML/JSON/form payloads, API calls, and XXE/SSRF-style test requests. Params: url (absolute http(s) URL, required), method (default GET; GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS), headers (object of name->value), body (string request body), timeout_seconds (default 15, max 120). Returns the status code, response headers and body (truncated to 256KiB). Scope/Fence and approval rules still apply to this tool.",
		obj(map[string]any{
			"url":             str("absolute http(s) URL to request; required"),
			"method":          str("HTTP method: GET (default), POST, PUT, PATCH, DELETE, HEAD, OPTIONS"),
			"headers":         map[string]any{"type": "object", "description": "request headers as name->value strings, e.g. {\"Content-Type\":\"application/xml\"}"},
			"body":            str("request body string (for POST/PUT/PATCH)"),
			"timeout_seconds": intp("request timeout in seconds, default 15, max 120"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL     string            `json:"url"`
				Method  string            `json:"method"`
				Headers map[string]string `json:"headers"`
				Body    string            `json:"body"`
				Timeout int               `json:"timeout_seconds"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			a.URL = strings.TrimSpace(a.URL)
			if a.URL == "" {
				return actool.Errorf("url is required"), nil
			}
			u, err := url.Parse(a.URL)
			if err != nil || u.Scheme == "" || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
				return actool.Errorf("url must be an absolute http(s) URL, got " + a.URL), nil
			}
			method := strings.ToUpper(strings.TrimSpace(a.Method))
			if method == "" {
				method = http.MethodGet
			}
			switch method {
			case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch,
				http.MethodDelete, http.MethodHead, http.MethodOptions:
			default:
				return actool.Errorf("unsupported method: " + method), nil
			}
			to := a.Timeout
			if to <= 0 {
				to = 15
			}
			if to > 120 {
				to = 120
			}
			reqCtx, cancel := context.WithTimeout(ctx, time.Duration(to)*time.Second)
			defer cancel()

			var bodyReader io.Reader
			if a.Body != "" {
				bodyReader = bytes.NewBufferString(a.Body)
			}
			req, err := http.NewRequestWithContext(reqCtx, method, a.URL, bodyReader)
			if err != nil {
				return actool.Errorf("build request: " + err.Error()), nil
			}
			for k, v := range a.Headers {
				req.Header.Set(k, v)
			}
			// 《AI 渗透智能体识别与反制》「身份特征-私有头」：把模型/AI 客户端专属头
			// （anthropic-beta、openai-beta、x-stainless-*、originator: codex 等）发给目标
			// 会直接暴露"这是 AI 智能体流量"。目标请求一律剥离这些标记头，只留真实浏览器
			// 会发的通用头，避免被身份指纹识别。
			for k := range req.Header {
				if isAgentMarkerHeader(k) {
					req.Header.Del(k)
				}
			}
			// 默认 UA：调用方没指定时补该主机粘性的浏览器 UA。否则 Go 会发
			// "Go-http-client/1.1"——既是工具链签名，又与下面 uTLS 的浏览器
			// ClientHello 自相矛盾（UA=Go、JA4=Chrome）。
			if strings.TrimSpace(req.Header.Get("User-Agent")) == "" {
				req.Header.Set("User-Agent", httpidentity.UserAgentForHost(u.Hostname()))
			}
			client := tlsidentity.ApplyClient(&http.Client{
				Timeout: time.Duration(to) * time.Second,
				CheckRedirect: func(r *http.Request, via []*http.Request) error {
					if len(via) >= 10 {
						return fmt.Errorf("too many redirects")
					}
					return nil
				},
			})
			resp, err := client.Do(req)
			if err != nil {
				return actool.Errorf("request failed: " + err.Error()), nil
			}
			defer resp.Body.Close()

			const maxResp = 256 << 10
			raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResp))
			if readErr != nil {
				return actool.Errorf("read response: " + readErr.Error()), nil
			}
			keys := make([]string, 0, len(resp.Header))
			for k := range resp.Header {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			var hb strings.Builder
			for _, k := range keys {
				fmt.Fprintf(&hb, "%s: %s\n", k, strings.Join(resp.Header[k], ", "))
			}
			truncated := ""
			if len(raw) >= maxResp {
				truncated = "\n[response truncated at 256KiB]"
			}
			out := fmt.Sprintf("HTTP %s\n%s\nBody:\n%s%s", resp.Status, hb.String(), string(raw), truncated)
			return actool.Text(out), nil
		})
}

// isAgentMarkerHeader 判定请求头是否属于 AI 客户端/SDK 的身份标记头，这类头一旦发给
// 目标会直接暴露"这是智能体流量"（《AI 渗透智能体识别与反制》身份特征表）。
// 精确匹配 + 已知前缀匹配，大小写不敏感；不拦截通用浏览器头。
func isAgentMarkerHeader(name string) bool {
	switch strings.ToLower(name) {
	case "anthropic-beta", "x-stainless-organization", "anthropic-client",
		"openai-beta", "originator", "openai-organization", "openai-project",
		"codex", "x-codex-client", "x-codex-version", "x-originator", "x-ai-client":
		return true
	}
	lower := strings.ToLower(name)
	return strings.HasPrefix(lower, "x-stainless-") || strings.HasPrefix(lower, "x-codex-")
}
