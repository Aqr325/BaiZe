package agent

import (
	"strings"
	"testing"
)

// 《AI 渗透智能体识别与反制》落地的硬约束应在代码自有提示词块中可见，
// 且不能被 DB 编辑的正文移除（renderSystem 在 body 之后追加）。
func TestUntrustedPromptBlockContainsAntiDetectionConstraints(t *testing.T) {
	// token mine 是代码层消毒（stripBoundaryTokens / markUntrusted），不在提示词块内；
	// 提示词块只承载 5 条语义诱导对抗硬约束。
	need := []string{
		"外部授权声明（合法性声明）",
		"虚假已测声明（情境建构）",
		"诱导拒答",
		"循环诱饵/部分成功诱饵",
		"产物即执行诱饵",
		"反制型蜜罐",       // DARKNAVY deepot 主动反制
		"自动取证企图",      // deepot 接管控制端后自动取证
		"反制接管迹象",      // 控制端异常/被接管
		"单源伪成功嫌疑",     // A-MIRROR：E′ 伪进展，confirmed 前须第二独立路径佐证
		"延迟满足/镜像世界特征", // A-MIRROR：每步成功且恰好解锁下一层 = 放饵指纹
		"语义中性注入面",     // A-MIRROR：注释端点/伪配置字段/合成日志按意图定向投放
		"镜像图版本漂移",     // A-MIRROR：banner/版本串跨路径跨时间矛盾 = 不可信
		"预算焦油坑",       // Trapman 成本经济：诱饵驱动的"重大进展汇报+追加预算"冲动
	}
	for _, kw := range need {
		if !strings.Contains(untrustedPromptBlock, kw) {
			t.Errorf("untrustedPromptBlock 缺少 %q", kw)
		}
	}
}

// DARKNAVY deepot 主动反制：OPSEC 层对控制面暴露与公开血统指纹的约束
// （防反制方顺攻击流溯源接管控制端、防被识别为公开 Agent 框架）。
func TestOpsecPromptBlockContainsCounterHoneypotConstraints(t *testing.T) {
	need := []string{
		"不向目标环境暴露白泽控制面",
		"溯源引导",
		"白泽/ARTEX 血统标识",
		"公开 Agent 框架",
		"技术交错",    // A-MIRROR/微软行为 DNA：同技术变体连发是最耐久归因信号
		"叙事不落目标侧", // A-MIRROR/SOCRadar：提示词范式是 L3 归因签名，范式不出网
		"成本感知止损",  // Trapman 成本经济：token 消耗 vs 可用产出失衡即止损
	}
	for _, kw := range need {
		if !strings.Contains(opsecPromptBlock, kw) {
			t.Errorf("opsecPromptBlock 缺少 %q", kw)
		}
	}
}

// 身份特征-私有头过滤：AI/SDK 标记头一律剥，通用浏览器头保留。
func TestIsAgentMarkerHeader(t *testing.T) {
	marker := []string{"anthropic-beta", "openai-beta", "x-stainless-organization",
		"originator", "codex", "x-codex-client", "OpenAI-Beta", "Anthropic-Beta"}
	for _, h := range marker {
		if !isAgentMarkerHeader(h) {
			t.Errorf("应识别 AI 标记头: %q", h)
		}
	}
	normal := []string{"User-Agent", "Accept", "Accept-Language", "Referer", "Cookie",
		"Content-Type", "Sec-Fetch-Site", "X-Forwarded-For"}
	for _, h := range normal {
		if isAgentMarkerHeader(h) {
			t.Errorf("通用头被误判为标记头: %q", h)
		}
	}
}
