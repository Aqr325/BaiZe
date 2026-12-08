package server

import (
	"context"
	"log"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/internal/vulnfeed"
)

// vulnIntelLastSyncKey 是漏洞情报上次定时同步时刻的 sched state 键（unix 秒）。
// 持久化以便重启后按周期续跑，不因重启而重复触发首轮。
const vulnIntelLastSyncKey = "vuln_intel_last_sync"

// vulnIntelTick 漏洞情报定时同步（挂在 Scheduler 的 5 秒 tick 上，见 scheduler.go）。
// 读配置：SyncEnabled 关闭则跳过；周期 = IntervalMins 分钟；首轮/重启后约 90s 触发
// （对标破军「启动后约 90 秒跑第一轮」）。同步本身在独立 goroutine 执行，不阻塞 tick。
func (s *Server) vulnIntelTick(now time.Time, startedAt time.Time) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	cfg := s.getVulnIntelConfig()
	if !cfg.SyncEnabled {
		return
	}
	if s.lastVulnIntelSync.IsZero() {
		// 首次：尝试从 sched state 恢复上次同步时间（重启续跑），无则按 90s 首轮。
		if raw, err := s.m.pg.GetSchedState(vulnIntelLastSyncKey); err == nil && raw != "" {
			if ts, e := strconv.ParseInt(raw, 10, 64); e == nil && ts > 0 {
				s.lastVulnIntelSync = time.Unix(ts, 0)
			}
		}
	}
	interval := time.Duration(cfg.IntervalMins) * time.Minute
	if s.lastVulnIntelSync.IsZero() {
		if now.Sub(startedAt) < 90*time.Second {
			return
		}
	} else if now.Sub(s.lastVulnIntelSync) < interval {
		return
	}
	s.lastVulnIntelSync = now
	_ = s.m.pg.SetSchedState(vulnIntelLastSyncKey, strconv.FormatInt(now.Unix(), 10))
	go s.runScheduledVulnSync(cfg)
}

// runScheduledVulnSync 后台执行一轮全量同步（nvd+kev+ghsa，按配置加 epss/poc）。
// 失败仅记日志不崩溃；单轮墙钟受 RunLimitMins 约束。
func (s *Server) runScheduledVulnSync(cfg vulnIntelConfig) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.RunLimitMins)*time.Minute)
	defer cancel()
	fetcher := vulnfeed.New(s.m.pg, cfg.buildVulnFeedConfig())
	start, end := vulnfeed.RecentWindow(cfg.BackfillDays)
	log.Printf("[vuln-intel] 定时同步开始 (周期=%dm 回填=%dd 上限=%dm)", cfg.IntervalMins, cfg.BackfillDays, cfg.RunLimitMins)

	if res, err := fetcher.FetchNVD(ctx, start, end); err != nil {
		log.Printf("[vuln-intel] nvd: %v", err)
	} else {
		log.Printf("[vuln-intel] nvd: fetched=%d upserted=%d skipped=%d errors=%d", res.Fetched, res.Upserted, res.Skipped, res.Errors)
	}
	if res, err := fetcher.FetchKEV(ctx); err != nil {
		log.Printf("[vuln-intel] kev: %v", err)
	} else {
		log.Printf("[vuln-intel] kev: fetched=%d upserted=%d errors=%d", res.Fetched, res.Upserted, res.Errors)
	}
	if res, err := fetcher.FetchGHSA(ctx); err != nil {
		log.Printf("[vuln-intel] ghsa: %v", err)
	} else {
		log.Printf("[vuln-intel] ghsa: fetched=%d upserted=%d skipped=%d errors=%d", res.Fetched, res.Upserted, res.Skipped, res.Errors)
	}
	if cfg.EpssDaily {
		if res, err := fetcher.FetchEPSS(ctx); err != nil {
			log.Printf("[vuln-intel] epss: %v", err)
		} else {
			log.Printf("[vuln-intel] epss: fetched=%d updated=%d errors=%d", res.Fetched, res.Upserted, res.Errors)
		}
	}
	if cfg.AggregatePoC {
		if cves, err := s.m.pg.RecentVulnIntelCVEs(ctx, cfg.BackfillDays, 200); err != nil {
			log.Printf("[vuln-intel] poc cves: %v", err)
		} else if res, err := fetcher.FetchPoC(ctx, cves); err != nil {
			log.Printf("[vuln-intel] poc: %v", err)
		} else {
			log.Printf("[vuln-intel] poc: fetched=%d upserted=%d errors=%d", res.Fetched, res.Upserted, res.Errors)
		}
	}
	log.Printf("[vuln-intel] 定时同步完成")
}
