package server

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/norma/skill"
)

// skillDirection maps a skill's directory base name to a direction bucket, so
// the model can pick the relevant skill group for the task at hand. This is the
// BaiZe adaptation of RedCat's route.py direction routing: skills are grouped by
// direction and the group index is surfaced to the model (norma's listing never
// drops skills, so we route by hinting rather than filtering).
func skillDirection(dirBase string) string {
	switch {
	case strings.HasPrefix(dirBase, "ad-"):
		return "AD"
	case strings.HasPrefix(dirBase, "ctf-"):
		return "CTF"
	case strings.HasPrefix(dirBase, "cloud-"):
		return "云"
	case strings.HasPrefix(dirBase, "ai-"):
		return "AI/LLM"
	case strings.HasPrefix(dirBase, "agentic-"):
		return "检测/防御"
	case strings.HasPrefix(dirBase, "c2-"):
		return "C2"
	case strings.HasPrefix(dirBase, "api-"):
		return "API"
	case strings.Contains(dirBase, "wireless") || strings.Contains(dirBase, "iot"):
		return "无线/IoT"
	case strings.Contains(dirBase, "authentication"):
		return "认证"
	case strings.Contains(dirBase, "container"):
		return "容器"
	case strings.Contains(dirBase, "recon"):
		return "侦察"
	case strings.Contains(dirBase, "bugbounty") || strings.Contains(dirBase, "bounty"):
		return "赏金"
	case strings.Contains(dirBase, "crypto"):
		return "密码"
	case strings.Contains(dirBase, "reverse") || strings.Contains(dirBase, "pwn"):
		return "逆向/二进制"
	case strings.Contains(dirBase, "forensics"):
		return "取证"
	case strings.Contains(dirBase, "osint"):
		return "OSINT"
	case strings.Contains(dirBase, "malware"):
		return "恶意分析"
	case strings.Contains(dirBase, "web"):
		return "Web"
	case strings.Contains(dirBase, "treadmill") || strings.Contains(dirBase, "deception"):
		// 持续欺骗逃脱：AgentTreadmill 类"跑步机"式欺骗（拼块重组/按需实例化/向量场）的
		// 识别与逃脱策略技能组（2026-12-30，arXiv:2612.41517v1）。
		return "持续欺骗逃脱"
	case strings.Contains(dirBase, "tarpit") || strings.Contains(dirBase, "trapman") ||
		strings.Contains(dirBase, "maze"):
		// 焦油坑逃脱：Trapman 类无尽迷宫蜜罐（永远差一点的战利品/无尽线索链/无状态生成）
		// 的识别与止损策略技能组（2026-12-31）。
		return "焦油坑逃脱"
	default:
		return "其他"
	}
}

// maxIndexNamesPerGroup caps how many names are inlined per direction group; the
// rest are summarized as "…共N个" to keep the hint compact in the prompt.
const maxIndexNamesPerGroup = 4

// skillDirectionIndex renders the direction-routing index appended to the Skill
// meta-tool description. Returns "" when there are no skills to index.
func skillDirectionIndex(skills []skill.Skill) string {
	groups := map[string][]string{}
	var order []string
	for _, s := range skills {
		dir := skillDirection(filepath.Base(s.Dir))
		if _, ok := groups[dir]; !ok {
			order = append(order, dir)
		}
		groups[dir] = append(groups[dir], s.Name)
	}
	if len(order) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("【技能方向索引】按任务方向优先选对应组（方向分组，技能仍可全部调用）：")
	for _, d := range order {
		names := groups[d]
		inline := names
		extra := 0
		if len(names) > maxIndexNamesPerGroup {
			inline = names[:maxIndexNamesPerGroup]
			extra = len(names) - maxIndexNamesPerGroup
		}
		b.WriteString("\n- " + d + ": " + strings.Join(inline, ", "))
		if extra > 0 {
			b.WriteString(fmt.Sprintf(" …共%d个", len(names)))
		}
	}
	return b.String()
}
