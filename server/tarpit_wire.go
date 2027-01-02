package server

// tarpit_wire.go — 焦油坑/无尽迷宫观察器（TarpitObserver）的 server 侧接线（2026-12-31）。
//
// 目的：把 agent/tarpit_detect.go 的行为层检测器接到真实事件流（Trapman 类蜜罐
// 靠"永远差一点的战利品 + 无尽线索链 + 无状态生成"拖死 AI 攻击代理）：
//
//	创建：Server.New 里 SetTarpitObserver + 启动 runTarpitWatchdog。
//	喂入：凭据类情报（IntelligenceRecord 回调，item.Kind=="credential"）→ feedTarpitLoot，
//	      由 TarpitLooksTeaser 判战利品是否呈"差一点"诱饵特征。
//	作用：watchdog 周期 EvaluateTarpitRisk → 命中信号置 SetTarpitEnvSuspect，
//	      prompt 构建时经 agent.TarpitEnvBlock() 动态追加 fail-safe 提示。
//
// 全部失败安全：解析/判定错误退化为保守值或不喂入，不阻塞凭据记录主流程。

import (
	"context"
	"log"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Aqr325/BaiZe/agent"
	"github.com/Aqr325/BaiZe/db"
)

// feedTarpitLoot 在凭据类情报记录时喂入焦油坑观察器：
//   - 解析关联资产 → host；
//   - 用 TarpitLooksTeaser 判定标题+内容是否呈"永远差一点"诱饵特征；
//   - RecordLoot：Teaser=诱饵特征；Usable=非诱饵（结构完整、未见掩码/截断/残缺）。
//
// 启发式说明：Usable 只表示"文本不像诱饵"，不是真实可用性验证——但足以让
// teaser 占比/零可用产出两类信号工作；文档里如实写明。
func feedTarpitLoot(pg *db.DB, obs *agent.TarpitObserver, ctx context.Context, taskID int64, in db.IntelligenceInput) {
	_ = ctx
	ids := in.AssetIDs

	host := ""
	if len(ids) > 0 {
		if assets, err := pg.Assets().GetByIDs(ids); err == nil && len(assets) > 0 {
			a := assets[0]
			switch {
			case a.Domain != "":
				host = a.Domain
			case a.URL != "":
				host = a.URL
			case a.IP != "":
				host = a.IP
			default:
				host = "asset"
			}
		}
	}
	if host == "" {
		host = "task"
	}

	text := in.Title + " " + in.Content
	teaser := agent.TarpitLooksTeaser(text)
	obs.RecordLoot(agent.TarpitLoot{
		Host:   host,
		Kind:   in.Kind,
		Text:   tarpitTruncateRunes(strings.TrimSpace(in.Title), 200),
		Teaser: teaser,
		Usable: !teaser,
		Time:   time.Now(),
	})
}

// tarpitTruncateRunes 保留前 n 个 rune（避免把中文摘要截成半个字符）。
func tarpitTruncateRunes(s string, n int) string {
	if n <= 0 || utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n])
}

// runTarpitWatchdog 周期评估默认观察器（taskID=0 场景）。命中信号 → SetTarpitEnvSuspect
// （prompt 层经 TarpitEnvBlockFor(0) 动态追加 fail-safe 提示）；信号消失 → 清除。
// 30s 周期、跟随 ctx 退出；观察器自含锁。
func runTarpitWatchdog(ctx context.Context, obs *agent.TarpitObserver) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			v := obs.EvaluateTarpitRisk()
			if len(v.Signals) > 0 {
				agent.SetTarpitEnvSuspect(v)
				if v.Suspect {
					log.Printf("[tarpit] 焦油坑/无尽迷宫环境可疑: signals=%v confidence=%.2f observed=%d advice=%s",
						v.Signals, v.Confidence, v.Observed, v.Advice)
				}
			} else {
				agent.ClearTarpitEnvSuspect()
			}
		}
	}
}

// tarpitTaskSpentTokens 从 llm_usage 计量账本取任务累计 token 消耗（input+output）。
// 返回 (total, ok)：查询失败 ok=false，调用方保留旧值（不把已累计的消耗清零）。
func tarpitTaskSpentTokens(pg *db.DB, taskID int64) (int64, bool) {
	models, err := pg.TokenByModel(strconv.FormatInt(taskID, 10))
	if err != nil {
		return 0, false
	}
	var total int64
	for _, m := range models {
		total += int64(m.InputTokens + m.OutputTokens)
	}
	return total, true
}

// runTarpitTaskWatchdogs 周期评估所有已注册的任务级观察器（按任务隔离）：
// 逐任务先同步任务累计 token 消耗（llm_usage 计量账本 → SetSpentTokens，幂等覆盖，
// 供 cost_sink 成本焦油坑放大器信号使用），再 EvaluateTarpitRisk，命中信号 →
// SetTarpitTaskVerdict（只影响该任务自己的 prompt），信号消失 → ClearTarpitTaskVerdict。
// 30s 周期、跟随 ctx 退出。pg 为 nil 时跳过 token 同步（仅行为信号照常评估）。
func runTarpitTaskWatchdogs(ctx context.Context, pg *db.DB) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			agent.ForEachTarpitTask(func(taskID int64, obs *agent.TarpitObserver) {
				if pg != nil {
					if spent, ok := tarpitTaskSpentTokens(pg, taskID); ok {
						obs.SetSpentTokens(spent)
					}
				}
				v := obs.EvaluateTarpitRisk()
				if len(v.Signals) > 0 {
					agent.SetTarpitTaskVerdict(taskID, v)
					if v.Suspect {
						log.Printf("[tarpit] 任务 %d 焦油坑/无尽迷宫环境可疑: signals=%v confidence=%.2f observed=%d spent_tokens=%d advice=%s",
							taskID, v.Signals, v.Confidence, v.Observed, v.SpentTokens, v.Advice)
					}
				} else {
					agent.ClearTarpitTaskVerdict(taskID)
				}
			})
		}
	}
}
