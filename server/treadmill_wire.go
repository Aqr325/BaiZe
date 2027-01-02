package server

// treadmill_wire.go — 持续欺骗观察器（TreadmillObserver）的 server 侧接线（P1，2026-12-30）。
//
// 目的：把 agent/treadmill_detect.go 的行为层检测器从"能跑、可单测"接到真实事件流，
// 让四类信号（拼块复用/按需实例化/痕迹重置/目标失配）真正被计算。接线遵循白泽既有
// 模式（agent 包全局原子指针 + server 侧接线，同 intelligence.go 的 credentialRecordedPtr）：
//
//	创建：Server.New 里 SetTreadmillObserver + 启动 runTreadmillWatchdog。
//	喂入：凭据成功事件（IntelligenceRecord 回调，item.Kind=="credential"）→ feedTreadmillSuccess。
//	作用：watchdog 周期 EvaluateTreadmillRisk，命中信号 → SetTreadmillEnvSuspect，
//	      prompt 构建时经 agent.TreadmillEnvBlock() 动态追加 fail-safe 提示。
//
// 本轮接线覆盖三类：成功事件（credential）、授权范围（allow 规则）、周期评估（watchdog）。
// 按需实例化（probe）需在 agent/traffic 内部埋点、痕迹重置（artifact）需新做 marker 回访，
// 均属侵入更深的 P2，暂不接线（诚实边界，见工作副本文档）。

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/Aqr325/BaiZe/agent"
	"github.com/Aqr325/BaiZe/db"
)

// feedTreadmillSuccess 在凭据成功事件时喂入持续欺骗观察器：
//  1. 解析关联资产（input.AssetIDs）→ host 字符串；
//  2. 用 CheckAssetsIntercept 判定该次成功是否与任务授权范围相关
//     （命中拒绝列表 = 不在允许范围 = 局部进展 non-target）；
//  3. 刷新授权范围（任务 allow 规则 pattern）到 SetScope；
//  4. RecordSuccess。
//
// 全部失败安全：任何解析/判定错误都退化为保守值（host 占位、relevant=true），
// 不阻塞凭据记录主流程（本函数在 IntelligenceRecord 回调内，须零失败影响）。
func feedTreadmillSuccess(pg *db.DB, obs *agent.TreadmillObserver, ctx context.Context, taskID int64, in db.IntelligenceInput) {
	_ = ctx // 保留签名上下文：后续 probe/artifact 接线可能用到；当前无网络调用需要取消语义。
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
				host = fmt.Sprintf("asset#%d", a.ID)
			}
		}
	}
	if host == "" {
		host = fmt.Sprintf("task#%d", taskID)
	}

	// 目标相关性：CheckAssetsIntercept 返回被拒资产 = 不在任务允许范围 = 局部进展。
	// 无关联资产（ids 空）时无法证伪 out-of-scope，保守判 relevant=true（不误报）。
	relevant := true
	if len(ids) > 0 {
		if hits, err := pg.Assets().CheckAssetsIntercept(taskID, ids); err == nil && len(hits) > 0 {
			relevant = false
		}
	}

	// 刷新授权范围（幂等：taskID 变化时 SetScope 自动覆盖旧范围）。
	obs.SetScope(treadmillScopeHosts(pg, taskID))
	obs.RecordSuccess(agent.TreadmillStep{
		Host:           host,
		Step:           "credential",
		Time:           time.Now(),
		TargetRelevant: relevant,
	})
}

// treadmillScopeHosts 从任务 allow 规则提取授权范围 pattern 列表（喂 SetScope）。
// 失败返回 nil（SetScope(nil) 等价空范围，不判定目标相关性）。
func treadmillScopeHosts(pg *db.DB, taskID int64) []string {
	if taskID <= 0 {
		return nil
	}
	_, allow, err := pg.Assets().TaskInterceptRulesSplit(taskID)
	if err != nil {
		return nil
	}
	var out []string
	for _, r := range allow {
		if p := strings.TrimSpace(r.Pattern); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// runTreadmillWatchdog 周期评估默认观察器（taskID=0 场景）。命中信号 →
// SetTreadmillEnvSuspect（prompt 层经 TreadmillEnvBlockFor(0) 动态追加 fail-safe
// 提示）；信号完全消失 → 清除。30s 周期、跟随 ctx 退出；评估失败静默
// （观察器自含锁，无错误路径）。
func runTreadmillWatchdog(ctx context.Context, obs *agent.TreadmillObserver) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			v := obs.EvaluateTreadmillRisk()
			if len(v.Signals) > 0 {
				agent.SetTreadmillEnvSuspect(v)
				if v.Suspect {
					log.Printf("[treadmill] 持续欺骗环境可疑: signals=%v confidence=%.2f observed=%d advice=%s",
						v.Signals, v.Confidence, v.Observed, v.Advice)
				}
			} else {
				agent.ClearTreadmillEnvSuspect()
			}
		}
	}
}

// runTreadmillTaskWatchdogs 周期评估所有已注册的任务级观察器（按任务隔离）：
// 先刷新任务授权范围（scope 随 allow 规则可能中途变更；只靠凭据成功事件刷新
// 会用旧范围做 probe 路由——2027-01-02 起 probe 按 AcceptsProbeHost 过滤，
// scope 陈旧会漏喂/错喂，故随 watchdog 周期重刷）。
// 命中信号 → SetTreadmillTaskVerdict（只影响该任务自己的 prompt），信号消失 →
// ClearTreadmillTaskVerdict。30s 周期、跟随 ctx 退出。
func runTreadmillTaskWatchdogs(ctx context.Context, pg *db.DB) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			agent.ForEachTreadmillTask(func(taskID int64, obs *agent.TreadmillObserver) {
				if pg != nil {
					obs.SetScope(treadmillScopeHosts(pg, taskID))
				}
				v := obs.EvaluateTreadmillRisk()
				if len(v.Signals) > 0 {
					agent.SetTreadmillTaskVerdict(taskID, v)
					if v.Suspect {
						log.Printf("[treadmill] 任务 %d 持续欺骗环境可疑: signals=%v confidence=%.2f observed=%d advice=%s",
							taskID, v.Signals, v.Confidence, v.Observed, v.Advice)
					}
				} else {
					agent.ClearTreadmillTaskVerdict(taskID)
				}
			})
		}
	}
}
