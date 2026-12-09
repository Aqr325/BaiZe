package server

import (
	"encoding/json"
	"log"
	"net/http"

	"github.com/Autumn-27/artex/internal/vulnfeed"
)

// vulnIntelConfigKey 是漏洞情报同步配置在 settings 表中的键（JSON 值）。
const vulnIntelConfigKey = "vuln_intel_config"

// vulnIntelConfig 是对标破军「同步配置」的漏洞情报配置。
type vulnIntelConfig struct {
	SyncEnabled  bool   `json:"sync_enabled"`   // 开启定时同步
	IntervalMins int    `json:"interval_mins"`  // 定时周期（分钟，默认 360=6h）
	NVDAPIKey    string `json:"nvd_api_key"`    // NVD API key（可选，提速限流）
	GitHubToken  string `json:"github_token"`   // GitHub token（可选，GHSA/PoC 提速）
	Proxy        string `json:"proxy"`          // 同步专用代理（空=直连）
	BackfillDays int    `json:"backfill_days"`  // 首次回填天数（1..90，默认 7）
	RunLimitMins int    `json:"run_limit_mins"` // 单轮上限分钟（默认 30）
	EpssDaily    bool   `json:"epss_daily"`     // 同步 EPSS 每日评分（只更新库内已有 CVE）
	AggregatePoC bool   `json:"aggregate_poc"`  // 聚合 GitHub PoC 仓库
}

// defaultVulnIntelConfig 返回配置默认值。
func defaultVulnIntelConfig() vulnIntelConfig {
	return vulnIntelConfig{
		SyncEnabled:  false,
		IntervalMins: 360,
		BackfillDays: 7,
		RunLimitMins: 30,
	}
}

// mergeVulnIntelConfig 用默认值补齐零值字段（新版本加字段后旧库兼容）。
func mergeVulnIntelConfig(c *vulnIntelConfig, def vulnIntelConfig) {
	if c.IntervalMins <= 0 {
		c.IntervalMins = def.IntervalMins
	}
	if c.BackfillDays <= 0 {
		c.BackfillDays = def.BackfillDays
	}
	if c.RunLimitMins <= 0 {
		c.RunLimitMins = def.RunLimitMins
	}
}

// clampVulnIntelConfig 把用户输入夹到合法范围。
func clampVulnIntelConfig(c *vulnIntelConfig) {
	if c.IntervalMins < 5 {
		c.IntervalMins = 5
	}
	if c.IntervalMins > 7*24*60 {
		c.IntervalMins = 7 * 24 * 60
	}
	if c.BackfillDays < 1 {
		c.BackfillDays = 1
	}
	if c.BackfillDays > 90 {
		c.BackfillDays = 90
	}
	if c.RunLimitMins < 1 {
		c.RunLimitMins = 1
	}
	if c.RunLimitMins > 12*60 {
		c.RunLimitMins = 12 * 60
	}
}

// getVulnIntelConfig 从 settings 读配置（无则返回默认）。
func (s *Server) getVulnIntelConfig() vulnIntelConfig {
	def := defaultVulnIntelConfig()
	if s.m == nil || s.m.pg == nil {
		return def
	}
	raw, ok, err := s.m.pg.GetSetting(vulnIntelConfigKey)
	if err != nil || !ok || raw == "" {
		return def
	}
	var c vulnIntelConfig
	if json.Unmarshal([]byte(raw), &c) != nil {
		return def
	}
	mergeVulnIntelConfig(&c, def)
	clampVulnIntelConfig(&c)
	return c
}

// saveVulnIntelConfig 写配置到 settings。
func (s *Server) saveVulnIntelConfig(c vulnIntelConfig) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return s.m.pg.SetSetting(vulnIntelConfigKey, string(b))
}

// buildVulnFeedConfig 用同步配置构建 vulnfeed 拉取器配置（key/代理/单轮上限）。
func (c vulnIntelConfig) buildVulnFeedConfig() vulnfeed.Config {
	return vulnfeed.Config{
		APIKey:      c.NVDAPIKey,
		GitHubToken: c.GitHubToken,
		Proxy:       c.Proxy,
	}
}

// vulnIntelConfigHandler 读配置（GET /api/vuln-intel/config）。
func (s *Server) vulnIntelConfigHandler(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.getVulnIntelConfig())
}

// vulnIntelConfigSaveHandler 写配置（PUT /api/vuln-intel/config）。
func (s *Server) vulnIntelConfigSaveHandler(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "存储未就绪")
		return
	}
	var c vulnIntelConfig
	if err := decodeJSON(r, &c); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败: "+err.Error())
		return
	}
	clampVulnIntelConfig(&c)
	if err := s.saveVulnIntelConfig(c); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"saved": c})
}

// vulnIntelStatsHandler 全库统计（GET /api/vuln-intel/stats）。
func (s *Server) vulnIntelStatsHandler(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "存储未就绪")
		return
	}
	st, err := s.m.pg.VulnIntelStats(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "统计失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// vulnIntelTestHandler 测试数据源连通性（POST /api/vuln-intel/test）。
// 用当前同步配置（key/代理）对三源各发最小请求，逐源回告 ok/error。
func (s *Server) vulnIntelTestHandler(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "存储未就绪")
		return
	}
	cfg := s.getVulnIntelConfig()
	fc := cfg.buildVulnFeedConfig()
	fc.MaxItems = 1
	fetcher := vulnfeed.New(s.m.pg, fc)

	out := map[string]any{}
	start, end := vulnfeed.RecentWindow(1)
	if _, err := fetcher.FetchNVD(r.Context(), start, end); err != nil {
		out["nvd"] = map[string]any{"ok": false, "error": err.Error()}
	} else {
		out["nvd"] = map[string]any{"ok": true}
	}
	if _, err := fetcher.FetchKEV(r.Context()); err != nil {
		out["kev"] = map[string]any{"ok": false, "error": err.Error()}
	} else {
		out["kev"] = map[string]any{"ok": true}
	}
	if _, err := fetcher.FetchGHSA(r.Context()); err != nil {
		out["ghsa"] = map[string]any{"ok": false, "error": err.Error()}
	} else {
		out["ghsa"] = map[string]any{"ok": true}
	}
	if !cfg.EpssDaily {
		out["epss"] = map[string]any{"ok": false, "error": "未开启 EPSS 每日评分"}
	} else if _, err := fetcher.FetchEPSS(r.Context()); err != nil {
		out["epss"] = map[string]any{"ok": false, "error": err.Error()}
	} else {
		out["epss"] = map[string]any{"ok": true}
	}
	log.Printf("[vuln-intel] test connectivity: %v", out)
	writeJSON(w, http.StatusOK, out)
}
