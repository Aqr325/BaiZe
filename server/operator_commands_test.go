package server

// 操作员指挥语言 + 泳道调度的回归测试。纯函数，确定性。
// 核心不变量：/命令解析正确；非命令/未知命令 → ok=false；
// 泳道分配确定（同面恒同泳道）、nLanes<=0 退化为单泳道。

import "testing"

func TestParseOperatorCommand(t *testing.T) {
	cases := []struct {
		in     string
		op     OperatorCommand
		arg    string
		wantOK bool
	}{
		{"/say 全员注意", OpSay, "全员注意", true},
		{"/say", OpSay, "", true},
		{"/pause", OpPause, "", true},
		{"/pause worker3", OpPause, "worker3", true},
		{"/report", OpReport, "", true},
		{"/su agent2", OpSu, "agent2", true},
		{"/help", OpHelp, "", true},
		// 大小写不敏感。
		{"/SAY 嗨", OpSay, "嗨", true},
		{"/Pause all", OpPause, "all", true},
		// 前导空格容忍。
		{"  /report", OpReport, "", true},
		// 非命令 / 未知。
		{"report", OpUnknown, "", false},
		{"", OpUnknown, "", false},
		{"/bogus", OpUnknown, "", false},
		{"/", OpUnknown, "", false},
	}
	for _, c := range cases {
		op, arg, ok := ParseOperatorCommand(c.in)
		if ok != c.wantOK || op != c.op || arg != c.arg {
			t.Errorf("Parse(%q) = (%v,%q,%v), want (%v,%q,%v)", c.in, op, arg, ok, c.op, c.arg, c.wantOK)
		}
	}
}

func TestParseOperatorCommandArgPreserved(t *testing.T) {
	// 参数保留内部空格（/say 的正文不能只取第一个词）。
	op, arg, ok := ParseOperatorCommand("/say  多词 消息 with spaces")
	if !ok || op != OpSay || arg != "多词 消息 with spaces" {
		t.Errorf("multi-word arg not preserved: %v/%q/%v", op, arg, ok)
	}
}

func TestAssignLaneDeterministic(t *testing.T) {
	// 同一面恒同一泳道（跨调用稳定）。
	if AssignLane("search", 4) != AssignLane("search", 4) {
		t.Error("same surface must map to same lane")
	}
	// 不同面分散（至少不会全部挤在同一泳道——hash 分散性）。
	seen := map[int]bool{}
	for _, s := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		seen[AssignLane(s, 4)] = true
	}
	if len(seen) < 2 {
		t.Errorf("lanes too concentrated: %v", seen)
	}
	// 越界防护。
	if lane := AssignLane("x", 4); lane < 0 || lane >= 4 {
		t.Errorf("lane out of range: %d", lane)
	}
	// nLanes<=0 退化为单泳道。
	if AssignLane("x", 0) != 0 || AssignLane("x", -1) != 0 {
		t.Error("nLanes<=0 must degrade to lane 0")
	}
}

func TestLaneSurfaces(t *testing.T) {
	surfaces := []string{"search", "login", "upload", "search", "", "admin"}
	groups := LaneSurfaces(surfaces, 4)
	// 空面被剔除；search 出现两次 → 同一泳道（分组里含 2 个 search）。
	total := 0
	for _, ss := range groups {
		total += len(ss)
	}
	if total != 5 {
		t.Errorf("empty surface should be dropped, total=%d want 5", total)
	}
	// 同一面恒同泳道：search 只落在一个 lane 里。
	searchLane := -1
	for lane, ss := range groups {
		for _, s := range ss {
			if s == "search" {
				if searchLane == -1 {
					searchLane = lane
				} else if searchLane != lane {
					t.Errorf("search split across lanes %d and %d", searchLane, lane)
				}
			}
		}
	}
	if searchLane == -1 {
		t.Error("search not assigned to any lane")
	}
}
