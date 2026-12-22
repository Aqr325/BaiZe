package server

import (
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/agent"
)

// 观测出口：把 agent 运行时两条守卫 ledger 的最近命中暴露给审计/排查层。
// 数据在 agent 进程内按 run（RunInfo）隔离，进程重启即清空——这是内存观测通道，
// 不是持久化存储；要历史留档需另接（如审计页定期落库）。
//
// 两个端点均走默认 JWT 鉴权（auth.go 只放行 /api/auth/* 与 /api/health），
// 审计接口不裸奔。

// guardLimitParam 解析 ?limit=N：默认 def，上限 max，非法返回 ok=false。
func guardLimitParam(r *http.Request, def, max int) (int, bool) {
	v := r.URL.Query().Get("limit")
	if v == "" {
		return def, true
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return 0, false
	}
	if n > max {
		n = max
	}
	return n, true
}

// dataFlowRecent 返回最近记录的 ASI06 跨调用数据流命中（最新在前）。
// GET /api/guard/dataflow/recent?limit=N  （默认 50，上限 200）
func (s *Server) dataFlowRecent(w http.ResponseWriter, r *http.Request) {
	limit, ok := guardLimitParam(r, 50, 200)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "limit 必须为正整数"})
		return
	}
	hits := agent.DataFlowRecentHits(limit)
	if hits == nil {
		hits = []agent.TaintHit{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"hits": hits})
}

// intentDriftRecent 返回最近记录的意图漂移命中（工具名不在注册表，最新在前）。
// GET /api/guard/intent-drift/recent?limit=N  （默认 50，上限 200）
func (s *Server) intentDriftRecent(w http.ResponseWriter, r *http.Request) {
	limit, ok := guardLimitParam(r, 50, 200)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "limit 必须为正整数"})
		return
	}
	hits := agent.IntentDriftRecentHits(limit)
	if hits == nil {
		hits = []agent.IntentDriftHit{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"hits": hits})
}

// guardCasesRecent 返回按 run 聚合、风险分降序的观测案件（案件化的命中视图）。
// 借鉴 DUPIN（USENIX Security 2026）：散点命中按证据子图聚合、稠密优先，
// 避免真信号被误报淹没。分数由确定性纯函数给出，逐条 rationale 可复盘。
// GET /api/guard/cases/recent?limit=N  （默认 50，上限 64）
func (s *Server) guardCasesRecent(w http.ResponseWriter, r *http.Request) {
	limit, ok := guardLimitParam(r, 50, 64)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "limit 必须为正整数"})
		return
	}
	cases := agent.GuardCases(limit)
	if cases == nil {
		cases = []agent.GuardCase{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"cases": cases})
}
