// Package guard — 独立带外熔断开关（HKMA「以 AI 对抗 AI」5+2 参考架构 §3）。
//
// 「带外」= 拉闸动作不经过 LLM 推理链、不依赖控制台进程存活、不需要 API 鉴权：
// 运维在宿主机 `touch <dataDir>/KILL_SWITCH` 即可拉闸，下一笔工具调用立刻被硬拒。
// 管理 API（POST /api/killswitch/trip）写的是同一个标志文件，两个入口等价。
//
// 与现有熔断的分工：
//   - loop_detector（动作循环熔断）、rhythm_guard（节奏熔断）是「检测式」自动熔断；
//   - KillSwitch 是「人控总闸」：一票否决全部工具调用，先于所有门禁（含 A0 只读），
//     不受 BAIZE_UNATTENDED_ALLOW_A3 / Fence / 自治级别任何放宽影响。
package guard

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const killSwitchReasonMax = 200

// KillSwitchStatus 是熔断开关对外可见的状态快照（GET /api/killswitch）。
type KillSwitchStatus struct {
	Tripped bool   `json:"tripped"`
	Reason  string `json:"reason,omitempty"`
	Source  string `json:"source,omitempty"` // "file"（带外文件）| "api"（管理端点）
	Since   int64  `json:"since,omitempty"`
	Path    string `json:"path,omitempty"`
}

// KillSwitch 是独立带外熔断开关。path 为空时为纯内存开关（测试/嵌入式场景）。
//
// 语义（path 非空时）：带外文件是唯一事实源——文件存在即熔断，删掉文件即复位
// （运维在宿主机 rm 即可，不必调 API）。latched 只在没有文件通道（path==""）
// 或 Trip 写文件失败时兜底，不覆盖「删除标志文件 = 复位」的带外契约。
type KillSwitch struct {
	mu       sync.RWMutex
	path     string
	latched  bool // 内存兜底：path 为空，或 Trip 写带外文件失败
	fileSeen bool // 上次判定时带外文件是否存在（仅用于 since/source 展示）
	reason   string
	source   string
	since    time.Time
}

// NewKillSwitch 构造一个以 path 为带外标志文件的熔断开关。
// 文件存在即熔断；文件内容（trim 后）作原因，空文件用默认文案。
func NewKillSwitch(path string) *KillSwitch {
	return &KillSwitch{path: path}
}

// Path 返回带外标志文件路径（空 = 纯内存）。
func (k *KillSwitch) Path() string {
	if k == nil {
		return ""
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.path
}

// Tripped 返回当前是否熔断及原因。
// 带外文件存在性每次现查（不缓存）——这是「带外」的立足点：运维 touch 文件后
// 下一笔调用立即生效，不需要重启、不需要 API 鉴权、不需要控制台存活；
// 反之运维 rm 文件即复位。
func (k *KillSwitch) Tripped() (bool, string) {
	if k == nil {
		return false, ""
	}
	k.mu.RLock()
	path := k.path
	k.mu.RUnlock()

	// 带外文件：存在即熔断，内容即原因（空文件用默认文案）。
	if path != "" {
		if _, statErr := os.Stat(path); statErr == nil {
			reason := ""
			if data, err := os.ReadFile(path); err == nil {
				reason = strings.TrimSpace(string(data))
			}
			if reason == "" {
				reason = "带外熔断开关文件已建立（" + filepath.Base(path) + "）"
			}
			reason = truncateReason(reason)
			// 记下文件触发状态，供 Status() 展示来源（不改写文件）。
			k.mu.Lock()
			if !k.fileSeen {
				k.fileSeen = true
				if k.since.IsZero() {
					k.since = time.Now()
				}
				if k.source == "" {
					k.source = "file"
				}
			}
			k.reason = reason
			k.mu.Unlock()
			return true, reason
		} else if !os.IsNotExist(statErr) {
			// 标志文件状态无法判定（权限/IO 异常）：fail-safe 按已熔断处理。
			reason := truncateReason("带外熔断开关文件不可判定，按熔断处理：" + statErr.Error())
			k.mu.Lock()
			if k.since.IsZero() {
				k.since = time.Now()
			}
			if k.source == "" {
				k.source = "file"
			}
			k.mu.Unlock()
			return true, reason
		}
		k.mu.Lock()
		k.fileSeen = false
		if !k.latched {
			// 无内存兜底：文件不存在即完全复位（清掉上次 trip 的 since/来源/原因，
			// 免得下次由外部文件再次触发时显示过期时间与来源）。
			k.since = time.Time{}
			k.source = ""
			k.reason = ""
		}
		latched, reason := k.latched, k.reason
		k.mu.Unlock()
		return latched, reason
	}

	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.latched, k.reason
}

// Trip 拉闸：置内存态并写带外标志文件（写失败不阻断——内存态已生效，返回 err 供调用方记录）。
func (k *KillSwitch) Trip(reason, source string) error {
	if k == nil {
		return nil
	}
	reason = truncateReason(strings.TrimSpace(reason))
	if reason == "" {
		reason = "操作员未填写原因"
	}
	if source == "" {
		source = "api"
	}
	k.mu.Lock()
	k.reason = reason
	k.source = source
	k.since = time.Now()
	path := k.path
	k.latched = path == "" // 没有文件通道时内存态生效；写文件失败再兜底
	k.mu.Unlock()

	if path == "" {
		return nil
	}
	if err := os.WriteFile(path, []byte(reason+"\n"), 0o644); err != nil {
		k.mu.Lock()
		k.latched = true
		k.mu.Unlock()
		return err
	}
	return nil
}

// Reset 复位：清内存态并删除带外标志文件。文件本不存在不算错。
func (k *KillSwitch) Reset() error {
	if k == nil {
		return nil
	}
	k.mu.Lock()
	k.latched = false
	k.fileSeen = false
	k.reason = ""
	k.source = ""
	k.since = time.Time{}
	path := k.path
	k.mu.Unlock()

	if path != "" {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// Status 返回状态快照：以 Tripped() 的实时判定为准（覆盖带外文件路径）。
func (k *KillSwitch) Status() KillSwitchStatus {
	if k == nil {
		return KillSwitchStatus{}
	}
	tripped, reason := k.Tripped()
	k.mu.RLock()
	st := KillSwitchStatus{
		Tripped: tripped,
		Reason:  reason,
		Source:  k.source,
		Since:   k.since.Unix(),
		Path:    k.path,
	}
	if !tripped {
		st.Source = ""
		st.Since = 0
		st.Reason = ""
	}
	k.mu.RUnlock()
	return st
}

func truncateReason(s string) string {
	if utf8.RuneCountInString(s) <= killSwitchReasonMax {
		return s
	}
	r := []rune(s)
	return string(r[:killSwitchReasonMax]) + "…"
}

// defaultKillSwitch 是全局默认带外开关（server 启动时 SetDefaultKillSwitch 挂到
// <dataDir>/KILL_SWITCH）。所有 Guard 在未显式挂 killSwitch 时回落到它——「带外」
// 精神：不需要逐任务配置，一处拉闸全量生效。
var defaultKillSwitch atomic.Pointer[KillSwitch]

// SetDefaultKillSwitch 设置全局默认带外开关（nil = 禁用）。
func SetDefaultKillSwitch(k *KillSwitch) { defaultKillSwitch.Store(k) }

// DefaultKillSwitch 返回全局默认带外开关（可能为 nil）。
func DefaultKillSwitch() *KillSwitch { return defaultKillSwitch.Load() }
