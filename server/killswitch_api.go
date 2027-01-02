package server

import (
	"encoding/json"
	"net/http"

	"github.com/Aqr325/BaiZe/guard"
)

// 独立带外熔断开关管理端点（HKMA 5+2 参考架构 §3）。
//
// 「带外」体现在两条等价入口：
//  1. 宿主机 `touch <dataDir>/KILL_SWITCH`（或写入原因后保存）——控制台/API 全挂也生效；
//  2. POST /api/killswitch/trip（本文件的处理器）——写同一个标志文件。
// 两者都要求下一笔工具调用立刻被 guard 硬拒（见 guard/killswitch.go）。

func (s *Server) getKillSwitch(w http.ResponseWriter, r *http.Request) {
	ks := guard.DefaultKillSwitch()
	if ks == nil {
		writeJSON(w, 200, map[string]any{"tripped": false, "configured": false})
		return
	}
	st := ks.Status()
	writeJSON(w, 200, map[string]any{
		"tripped":    st.Tripped,
		"reason":     st.Reason,
		"source":     st.Source,
		"since":      st.Since,
		"path":       st.Path,
		"configured": true,
	})
}

func (s *Server) tripKillSwitch(w http.ResponseWriter, r *http.Request) {
	ks := guard.DefaultKillSwitch()
	if ks == nil {
		writeJSON(w, 500, map[string]any{"error": "kill switch not initialized"})
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)
	err := ks.Trip(req.Reason, "api")
	st := ks.Status()
	resp := map[string]any{
		"tripped": st.Tripped,
		"reason":  st.Reason,
		"source":  st.Source,
		"since":   st.Since,
		"path":    st.Path,
	}
	if err != nil {
		// 内存态已生效（Tripped() 仍返回 true），但带外文件没写成——明确暴露而非静默。
		resp["file_error"] = err.Error()
	}
	writeJSON(w, 200, resp)
}

func (s *Server) resetKillSwitch(w http.ResponseWriter, r *http.Request) {
	ks := guard.DefaultKillSwitch()
	if ks == nil {
		writeJSON(w, 500, map[string]any{"error": "kill switch not initialized"})
		return
	}
	if err := ks.Reset(); err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"tripped": false})
}
