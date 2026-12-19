package agent

import (
	"strings"
	"testing"
)

// TestEnhancementAgentSeeds 验证三个增强角色的默认提示词与动态种子表一致且非空。
func TestEnhancementAgentSeeds(t *testing.T) {
	seeds := BuiltinPromptSeedsForDynamic()
	if len(seeds) != 3 {
		t.Fatalf("BuiltinPromptSeedsForDynamic 应含 3 个角色，实际 %d", len(seeds))
	}
	want := map[string]string{
		"batch_reporter": BatchReporterDefaultPrompt,
		"asset_recon":    AssetReconDefaultPrompt,
		"redteam":        RedTeamDefaultPrompt,
	}
	for key, tmpl := range want {
		got, ok := seeds[key]
		if !ok {
			t.Fatalf("动态种子缺少角色 %q", key)
		}
		if got != tmpl {
			t.Fatalf("角色 %q 种子与常量不一致", key)
		}
		if strings.TrimSpace(tmpl) == "" {
			t.Fatalf("角色 %q 默认提示词为空", key)
		}
	}
}

// TestEnhancementAgentPrompts 验证每个角色的默认提示词都声明了核心纪律（不越权/真实证据）。
func TestEnhancementAgentPrompts(t *testing.T) {
	cases := map[string]struct {
		tmpl     string
		mustHave []string
	}{
		"batch_reporter": {BatchReporterDefaultPrompt, []string{"汇总", "只基于真实证据", "不重复渗透", "证据卫生", "字段级脱敏", "采集时间"}},
		"asset_recon":    {AssetReconDefaultPrompt, []string{"资产测绘", "只在授权范围", "登记真实数据"}},
		"redteam":        {RedTeamDefaultPrompt, []string{"横向", "立足", "对抗式自检", "只在授权范围"}},
	}
	for key, c := range cases {
		for _, s := range c.mustHave {
			if !strings.Contains(c.tmpl, s) {
				t.Errorf("角色 %q 提示词缺少 %q", key, s)
			}
		}
	}
}

// TestReporterPromptsEvidenceHygiene 锁定两个报告 Agent 的证据卫生/脱敏纪律。
// 来源：清影网络安全研究室《AI 渗透测试的下半场，拼的是证据链》第六节——
// 报告含真实手机号/身份证/内部IP，转发即二次泄露；脱敏须写进流程而非交付前收尾。
// 该纪律是防二次泄露的硬要求，未来重构提示词不得丢失。
func TestReporterPromptsEvidenceHygiene(t *testing.T) {
	cases := map[string]struct {
		tmpl     string
		mustHave []string
	}{
		"reporter":       {ReporterDefaultPrompt, []string{"证据卫生", "字段级脱敏", "脱敏", "采集时间", "账号", "不脱敏"}},
		"batch_reporter": {BatchReporterDefaultPrompt, []string{"证据卫生", "字段级脱敏", "采集时间", "不脱敏"}},
	}
	for key, c := range cases {
		for _, s := range c.mustHave {
			if !strings.Contains(c.tmpl, s) {
				t.Errorf("报告角色 %q 提示词缺少证据卫生要素 %q", key, s)
			}
		}
	}
}

// TestRetesterPromptEvidenceAge 锁定复测提示词的「证据年龄」纪律。
// 来源：清影网络安全研究室《AI 渗透测试的证据链》——证据有保质期，
// 采集时间是复测不通过（尤其判 fixed）时的唯一解释依据；三个月前能复现的
// 越权可能已被修掉或环境已漂移。数据管道已把 snapshot.finding.created_at
// 喂给复测 Agent（to_jsonb(f)），这里锁住「引导 Agent 去看它」的纪律。
func TestRetesterPromptEvidenceAge(t *testing.T) {
	mustHave := []string{
		"证据年龄",
		"snapshot.finding.created_at",
		"近似下界",
		"环境漂移",
		"inconclusive",
	}
	for _, s := range mustHave {
		if !strings.Contains(RetesterDefaultPrompt, s) {
			t.Errorf("复测提示词缺少证据年龄要素 %q", s)
		}
	}
}
