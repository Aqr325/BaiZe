package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func goalNodeWithText(t *testing.T, text string) *db.Node {
	t.Helper()
	b, err := json.Marshal(map[string]any{"text": text})
	if err != nil {
		t.Fatal(err)
	}
	return &db.Node{Kind: db.KindGoal, Payload: b}
}

func fixedMeasure(m goalMeasure) goalMeasurer {
	return func() goalMeasure { return m }
}

func TestParseQuantifiedGoals(t *testing.T) {
	cases := []struct {
		text     string
		wantKind string
		wantVal  float64
		wantNone bool
	}{
		{"拿下 admin 后台权限", "", 0, true},
		{"覆盖度 100% 的资产", "coverage", 100, false},
		{"覆盖率达到 80% 即可", "coverage", 80, false},
		{"Coverage ≥ 90%", "coverage", 90, false},
		{"至少 3 个漏洞", "findings", 3, false},
		{"发现 5 个以上高危漏洞", "findings", 5, false},
		{"拿到 2 个 findings", "findings", 2, false},
		{"CVE-2024-1234 已复核", "", 0, true},                // 纯编号不触发
		{"覆盖度提升到 85% 并找到至少 4 个漏洞", "coverage", 85, false}, // 多门槛取其一验证
	}
	for _, c := range cases {
		got := parseQuantifiedGoals(c.text)
		if c.wantNone {
			if len(got) != 0 {
				t.Errorf("%q: 期望无量化门槛, got %+v", c.text, got)
			}
			continue
		}
		if len(got) == 0 || got[0].kind != c.wantKind || got[0].threshold != c.wantVal {
			t.Errorf("%q: 期望 %s=%.0f, got %+v", c.text, c.wantKind, c.wantVal, got)
		}
	}
}

func TestCheckGoalAcceptance(t *testing.T) {
	available := fixedMeasure(goalMeasure{
		CoveragePct: 40, CoverageAvail: true,
		FindingsTotal: 2, FindingsAvail: true,
	})

	t.Run("量化目标未达标-拒绝", func(t *testing.T) {
		n := goalNodeWithText(t, "覆盖度 100% 的资产")
		ok, why := checkGoalAcceptance(n, available)
		if ok {
			t.Fatal("覆盖度 40% 却标 met 应被拒绝")
		}
		if !strings.Contains(why, "40.0%") || !strings.Contains(why, "100.0%") {
			t.Errorf("说明应含实测与门槛, got %q", why)
		}
	})

	t.Run("量化目标达标-放行", func(t *testing.T) {
		n := goalNodeWithText(t, "覆盖度 40% 的资产")
		if ok, why := checkGoalAcceptance(n, available); !ok {
			t.Fatalf("实测 40 达标应放行, got %q", why)
		}
	})

	t.Run("漏洞数未达标-拒绝", func(t *testing.T) {
		n := goalNodeWithText(t, "至少 3 个漏洞")
		if ok, why := checkGoalAcceptance(n, available); ok {
			t.Fatal("实测 2 个漏洞 < 3 应被拒绝")
		} else if !strings.Contains(why, "2 < 3") {
			t.Errorf("说明应含 2 < 3, got %q", why)
		}
	})

	t.Run("漏洞数达标-放行", func(t *testing.T) {
		n := goalNodeWithText(t, "拿到 2 个 findings")
		if ok, why := checkGoalAcceptance(n, available); !ok {
			t.Fatalf("实测 2 达标应放行, got %q", why)
		}
	})

	t.Run("定性目标-放行", func(t *testing.T) {
		n := goalNodeWithText(t, "拿到 admin 后台权限")
		if ok, why := checkGoalAcceptance(n, available); !ok {
			t.Fatalf("定性目标不应被拦, got %q", why)
		}
	})

	t.Run("观测不可用-fail-open", func(t *testing.T) {
		unavailable := fixedMeasure(goalMeasure{CoveragePct: 40, CoverageAvail: false, FindingsAvail: false})
		n := goalNodeWithText(t, "覆盖度 100% 且至少 9 个漏洞")
		if ok, why := checkGoalAcceptance(n, unavailable); !ok {
			t.Fatalf("实测不可得时应放行, got %q", why)
		}
	})

	t.Run("无测量器-放行", func(t *testing.T) {
		n := goalNodeWithText(t, "覆盖度 100%")
		if ok, why := checkGoalAcceptance(n, nil); !ok {
			t.Fatalf("无测量器应放行, got %q", why)
		}
	})

	t.Run("多门槛-任一未达标即拒绝", func(t *testing.T) {
		n := goalNodeWithText(t, "覆盖度 40% 并找到至少 4 个漏洞")
		if ok, why := checkGoalAcceptance(n, available); ok {
			t.Fatal("覆盖度达标但漏洞数 2<4 应拒绝")
		} else if !strings.Contains(why, "2 < 4") {
			t.Errorf("应指出漏洞数缺口, got %q", why)
		}
	})

	t.Run("空节点-放行", func(t *testing.T) {
		if ok, why := checkGoalAcceptance(nil, available); !ok {
			t.Fatalf("空节点应放行, got %q", why)
		}
	})
}

// TestCheckAllGoalsAcceptance 覆盖 goal_met 的收官级闸门：任一目标的量化
// 硬指标未达标就不许整体收官，杜绝"跳过 prove_goal 直接 goal_met"的绕过。
func TestCheckAllGoalsAcceptance(t *testing.T) {
	measure := fixedMeasure(goalMeasure{
		CoveragePct: 40, CoverageAvail: true,
		FindingsTotal: 2, FindingsAvail: true,
	})

	t.Run("全部达标-放行", func(t *testing.T) {
		goals := []*db.Node{
			goalNodeWithText(t, "拿下 admin 后台权限"), // 定性目标
			goalNodeWithText(t, "覆盖度 30%"),
			goalNodeWithText(t, "至少 2 个漏洞"),
		}
		if ok, why := checkAllGoalsAcceptance(goals, measure); !ok {
			t.Fatalf("全部达标应放行, got %q", why)
		}
	})

	t.Run("任一目标未达标-拒绝收官", func(t *testing.T) {
		goals := []*db.Node{
			goalNodeWithText(t, "覆盖度 30%"),  // 达标
			goalNodeWithText(t, "至少 5 个漏洞"), // 未达标：实测 2
		}
		ok, why := checkAllGoalsAcceptance(goals, measure)
		if ok {
			t.Fatal("量化目标未达标时 goal_met 必须拒绝")
		}
		if !strings.Contains(why, "2 < 5") {
			t.Errorf("应指出具体缺口, got %q", why)
		}
	})
}
