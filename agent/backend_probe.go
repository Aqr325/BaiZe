// Package agent — LLM 后端真实性探针。
//
// 背景：Unit 42 在 2026-12 的报告里披露，一个 ARTEX 操作把防守方的 AI 蜜罐
// （伪装成暴露的 Ollama 端点）加进了自己的 LLM 后端池，随后 616 条真实任务
// prompt 把 agent 的系统提示、知识图摘录和 worker 结论全套送进了蜜罐。
//
// 白泽的既有连接测试（TestConnection）只验证"端点能回话"——一个只会回 OK 的
// 蜜罐照样通过。本文件提供一道可选的真实性校验：每次生成随机挑战，要求模型
// 做一次确定性字符串变换。预置答案的蜜罐答不出随机挑战，真模型则毫无压力。
//
// 刻意不使用 ARTEX 的探针字符串（"Reply with exactly: OK" / "PONG"）：照抄会
// 让白泽在 Unit42 那类检测器面前坐实 ARTEX 指纹。
package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/norma/agentcore"
	acperm "github.com/Autumn-27/norma/permission"
)

// Challenge is a one-time backend-authenticity question. Nonce is random per
// call, so a decoy that replays a fixed answer cannot pass.
type Challenge struct {
	Nonce    string // 6 hex chars
	Expected string // reverse of Nonce
}

// NewChallenge builds a random challenge. crypto/rand is used so the nonce is
// unpredictable — a decoy cannot pre-load the answer. Palindromes are rejected:
// a palindrome reverses to itself, so a model could "pass" by echoing the nonce
// without doing the transform, weakening the challenge.
func NewChallenge() (Challenge, error) {
	for {
		b := make([]byte, 3)
		if _, err := rand.Read(b); err != nil {
			return Challenge{}, fmt.Errorf("生成后端探针随机数失败: %w", err)
		}
		nonce := hex.EncodeToString(b) // 6 lowercase hex chars
		rev := reverse(nonce)
		if nonce == rev {
			continue
		}
		return Challenge{Nonce: nonce, Expected: rev}, nil
	}
}

func reverse(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}

// probeSystemPrompt deliberately avoids ARTEX's exact probe strings. It asks
// for a simple, deterministic transform that any real model can do but a fixed
// answer decoy cannot.
func probeSystemPrompt(c Challenge) string {
	return "你是后端真实性校验。只输出这个字符串倒过来写的结果，不要解释、不要思考、不要别的字：\n" + c.Nonce
}

// VerifyReply reports whether the model's reply contains the expected answer.
// Extraction is tolerant: it strips common wrappers, quotes and whitespace so a
// model that says "答案是 2c9f3a" still passes. It does NOT scan the whole reply
// loosely — the answer must appear as a standalone token, so a long ramble that
// happens to contain the characters in order does not count.
func (c Challenge) VerifyReply(reply string) bool {
	want := strings.ToLower(c.Expected)
	for _, tok := range strings.FieldsFunc(strings.ToLower(reply), func(r rune) bool {
		return !(r >= '0' && r <= '9') && !(r >= 'a' && r <= 'f')
	}) {
		if tok == want {
			return true
		}
	}
	return false
}

// ProbeBackend sends one random challenge through cfg's provider and returns
// (verdict, detail). Verdict is "genuine" when the model answered correctly,
// "suspicious" when it replied but failed the challenge (a decoy signature), or
// "unreachable" when the endpoint could not be reached at all.
//
// It never mutates cfg and reuses the same 30s budget as TestConnection.
func ProbeBackend(ctx context.Context, c Config, timeout time.Duration) (verdict, detail string) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ch, err := NewChallenge()
	if err != nil {
		return "unreachable", err.Error()
	}
	prov, err := c.NewProvider()
	if err != nil {
		return "unreachable", err.Error()
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	reply, err := agentcore.Run(probeCtx, agentcore.Options{
		Provider:       prov,
		SystemPrompt:   []string{probeSystemPrompt(ch)},
		PermissionMode: acperm.ModeBypass,
		MaxTurns:       1,
		MaxTokens:      2048,
		NonStreaming:   !c.Stream,
	}, "请输出倒序结果")
	if err != nil {
		return "unreachable", sanitizeProbeErr(err)
	}
	reply = strings.TrimSpace(reply)
	if reply == "" {
		return "suspicious", "后端无回复内容"
	}
	if ch.VerifyReply(reply) {
		return "genuine", "随机挑战校验通过"
	}
	return "suspicious", "后端未通过随机挑战（可能是蜜罐或固定应答代理）；期望 " + ch.Expected
}

func sanitizeProbeErr(err error) string {
	s := strings.ReplaceAll(strings.TrimSpace(err.Error()), "\n", " ")
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}
