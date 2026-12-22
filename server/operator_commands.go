package server

// operator_commands.go
//
// 操作员指挥语言 + 泳道调度 —— 借鉴 Suijin Operator Console「一块屏指挥一支队伍」：
//   键盘优先，/say 跟全员说话、/pause 挂起、/report 收尾、/su 直接化身某个 agent；
//   想上规模就开 Swarm，协调器发活，代理各占一条泳道，沙箱代理跑在一次性容器里。
//
// 白泽的对应物：
//   1. ParseOperatorCommand：把键盘命令解析为结构化指令（/say /pause /report /su /help）。
//      纯函数、确定性，供 Operator Console / 指挥面复用。
//   2. AssignLane：按「目标面」确定性地分配泳道（hash 取模），同一目标面恒落同一
//      泳道——多代理并行时不会争抢同一目标（泳道天然去重），对应 Suijin 的
//      「代理各占一条泳道，避免重复烧同一个 payload」。
//
// 两个都是纯函数（无副作用、可单测），绝不臆造。与 guard.CoverageTracker 互补：
// 覆盖率跟踪器负责「发现偏航」，本文件负责「如何分配泳道去规避偏航」。

import "hash/fnv"

// OperatorCommand 是操作员命令类型。
type OperatorCommand int

const (
	OpSay     OperatorCommand = iota // /say <msg>      全员广播
	OpPause                          // /pause [agent]  挂起（空 = 全员）
	OpReport                         // /report         收尾生成报告
	OpSu                             // /su <agent>     化身某 agent
	OpHelp                           // /help           列出命令
	OpUnknown                        // 无法识别
)

// opCommandNames 命令名 → 类型（小写，无前导斜杠）。
var opCommandNames = map[string]OperatorCommand{
	"say":    OpSay,
	"pause":  OpPause,
	"report": OpReport,
	"su":     OpSu,
	"help":   OpHelp,
}

// ParseOperatorCommand 解析一条操作员键盘命令。
// 返回 (op, arg, ok)：ok=false 表示非命令（不含前导 /）或无法识别（OpUnknown）。
//   - "/say 消息" → (OpSay, "消息", true)
//   - "/pause" → (OpPause, "", true)；"/pause worker3" → (OpPause, "worker3", true)
//   - "/report" → (OpReport, "", true)
//   - "/su agent2" → (OpSu, "agent2", true)
//   - "/help" → (OpHelp, "", true)
//
// 大小写不敏感（/SAY 与 /say 等价）。
func ParseOperatorCommand(cmd string) (op OperatorCommand, arg string, ok bool) {
	trimmed := cmd
	for len(trimmed) > 0 && (trimmed[0] == ' ' || trimmed[0] == '\t') {
		trimmed = trimmed[1:]
	}
	if len(trimmed) == 0 || trimmed[0] != '/' {
		return OpUnknown, "", false
	}
	body := trimmed[1:]
	// 取第一个词作为命令名（到空格/换行为止）。
	idx := 0
	for idx < len(body) && body[idx] != ' ' && body[idx] != '\t' && body[idx] != '\n' {
		idx++
	}
	name := body[:idx]
	rest := body[idx:]
	rest = trimSpace(rest)
	// 大小写不敏感。
	name = lower(name)
	op, found := opCommandNames[name]
	if !found {
		return OpUnknown, "", false
	}
	if op == OpSay || op == OpSu || op == OpPause {
		return op, rest, true
	}
	return op, "", true
}

// AssignLane 按「目标面」确定性地分配泳道（0..nLanes-1）。
// 同一目标面恒落同一泳道（hash 取模，跨会话稳定）——多代理并行不争抢同一目标；
// 不同目标面大概率分散到不同泳道。nLanes<=0 → 恒 0（单泳道，无调度）。
func AssignLane(surface string, nLanes int) int {
	if nLanes <= 0 || surface == "" {
		return 0
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(surface))
	return int(h.Sum32() % uint32(nLanes))
}

// LaneSurfaces 把一组目标面分配到 nLanes 条泳道，返回 泳道号 → 目标面 分组。
// 纯函数：同输入恒同分组，供协调器按泳道派发（每泳道一个 agent，天然去重）。
func LaneSurfaces(surfaces []string, nLanes int) map[int][]string {
	out := map[int][]string{}
	for _, s := range surfaces {
		if s == "" {
			continue
		}
		lane := AssignLane(s, nLanes)
		out[lane] = append(out[lane], s)
	}
	return out
}

// ── 小工具（避免引入 strings，保持零依赖）──────────────────────────────

func trimSpace(s string) string {
	start, end := 0, len(s)
	for start < end && (s[start] == ' ' || s[start] == '\t' || s[start] == '\n' || s[start] == '\r') {
		start++
	}
	for end > start && (s[end-1] == ' ' || s[end-1] == '\t' || s[end-1] == '\n' || s[end-1] == '\r') {
		end--
	}
	return s[start:end]
}

func lower(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}
