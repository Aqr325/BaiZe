package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestWorkerChatMarkerNoFamilyTemplateString(t *testing.T) {
	m := workerChatMarker("req-42")
	if strings.Contains(m, "ARTEX") {
		t.Fatalf("worker chat marker 不应逐字复现家族模板串: %s", m)
	}
	if !strings.HasPrefix(m, "<!-- BZ_") || !strings.HasSuffix(m, "req-42 -->") {
		t.Fatalf("marker 结构异常: %s", m)
	}
	// 同进程内稳定，保证人工对话注入去重逻辑成立
	if workerChatMarker("req-42") != m {
		t.Fatal("同进程内 marker 应稳定")
	}
}

func TestHasWorkerChatMessageCompatibility(t *testing.T) {
	ok := []llm.Message{
		llm.UserText(workerChatMarker("req-1") + "\n新意图"),
	}
	if !hasWorkerChatMessage(ok, "req-1") {
		t.Fatal("新 marker 未被识别")
	}
	if hasWorkerChatMessage(ok, "req-2") {
		t.Fatal("不同 requestID 不应命中")
	}
	legacy := []llm.Message{
		llm.UserText("<!-- ARTEX_WORKER_CHAT:req-9 -->\n历史意图"),
	}
	if !hasWorkerChatMessage(legacy, "req-9") {
		t.Fatal("历史 ARTEX_WORKER_CHAT 应兼容识别")
	}
}
