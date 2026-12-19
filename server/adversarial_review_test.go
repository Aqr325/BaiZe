package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// adversarialReview 端点的 CI 测试：需隔离 PG（ARTEX_PG_DSN），本地无配置跳过。
// 覆盖：校验失败 / agree 采纳 / disagree 打回重验（状态+证据降级）/ inconclusive 保持。

// adversarialReq 构造带 path value 的请求。handler 用 r.PathValue("id") 取 id，
// 直接 httptest.NewRequest 不带路由参数会恒得 0 → 400；补上才能真跑端点逻辑。
func adversarialReq(id int64, body string) *http.Request {
	req := httptest.NewRequest("POST", "/api/exploration/findings/"+strconv.FormatInt(id, 10)+"/adversarial-review", strings.NewReader(body))
	req.SetPathValue("id", strconv.FormatInt(id, 10))
	return req
}

func adversarialReviewServer(t *testing.T) *Server {
	t.Helper()
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("requires isolated ARTEX_PG_DSN")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	return &Server{m: &Manager{pg: pg, interceptor: intercept.New(pg)}}
}

func TestAdversarialReviewValidation(t *testing.T) {
	s := adversarialReviewServer(t)
	// bad id
	w := httptest.NewRecorder()
	s.adversarialReview(w, adversarialReq(0, `{"outcome":"agree","proposed_status":"confirmed"}`))
	if w.Code != 400 {
		t.Fatalf("bad id: status=%d body=%s", w.Code, w.Body.String())
	}
	// bad outcome
	w = httptest.NewRecorder()
	s.adversarialReview(w, adversarialReq(1, `{"outcome":"bogus","proposed_status":"confirmed"}`))
	if w.Code != 400 {
		t.Fatalf("bad outcome: status=%d body=%s", w.Code, w.Body.String())
	}
	// bad proposed_status
	w = httptest.NewRecorder()
	s.adversarialReview(w, adversarialReq(1, `{"outcome":"agree","proposed_status":"ignored"}`))
	if w.Code != 400 {
		t.Fatalf("bad proposed_status: status=%d body=%s", w.Code, w.Body.String())
	}
	// not found
	w = httptest.NewRecorder()
	s.adversarialReview(w, adversarialReq(999999, `{"outcome":"agree","proposed_status":"confirmed"}`))
	if w.Code != 404 {
		t.Fatalf("not found: status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestAdversarialReviewAgreeAdopt(t *testing.T) {
	s := adversarialReviewServer(t)
	id := createAdversarialFinding(t, s, db.FindingPending)
	defer s.m.pg.DeleteFinding(id)
	// 有代码层可核验的实测产出（独立复测 remote_verified）才允许 agree 自动升 confirmed。
	if err := s.m.pg.SetFindingEvidenceGrade(id, db.EvidenceGradeRemoteVerified); err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	s.adversarialReview(w, adversarialReq(id, `{"outcome":"agree","proposed_status":"confirmed","reason":"reviewer concurs"}`))
	if w.Code != 200 {
		t.Fatalf("agree: status=%d body=%s", w.Code, w.Body.String())
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil || f == nil {
		t.Fatal(err)
	}
	if f.Status != db.FindingConfirmed {
		t.Fatalf("agree + 实测产出 should adopt confirmed, got %q", f.Status)
	}
	if f.EvidenceGrade != db.EvidenceGradeRemoteVerified {
		t.Fatalf("agree should not change grade, got %q", f.EvidenceGrade)
	}
}

// TestAdversarialReviewAgreeLocalEffectNoTrafficHeld：local_effect 可由模型自报，
// 未绑真实流量时不能靠 agree 自动升 confirmed——这是本轮审计修掉的绕过路径。
func TestAdversarialReviewAgreeLocalEffectNoTrafficHeld(t *testing.T) {
	s := adversarialReviewServer(t)
	id := createAdversarialFinding(t, s, db.FindingPending)
	defer s.m.pg.DeleteFinding(id)
	if err := s.m.pg.SetFindingEvidenceGrade(id, db.EvidenceGradeLocalEffect); err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	s.adversarialReview(w, adversarialReq(id, `{"outcome":"agree","proposed_status":"confirmed","reason":"reviewer concurs"}`))
	if w.Code != 200 {
		t.Fatalf("agree-local-effect: status=%d body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"disposition":"hold"`) {
		t.Fatalf("local_effect 无流量应改判 hold, body=%s", w.Body.String())
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil || f == nil {
		t.Fatal(err)
	}
	if f.Status != db.FindingPending {
		t.Fatalf("local_effect 无流量必须保持 pending, got %q", f.Status)
	}
}

// TestAdversarialReviewAgreeSelfClaimHeld 是产出核验闸的核心反例：
// 证据链四要素齐全（fixture 有 h.go:1 / a -> b / 前置 / 影响），但证据等级仍是
// 纯自报(self_claim) 时，Review Agent 的一句 agree 不足以升 confirmed——
// 两个 Agent 互相点头不等于独立验证，必须改判 hold 交人工裁决。
func TestAdversarialReviewAgreeSelfClaimHeld(t *testing.T) {
	s := adversarialReviewServer(t)
	id := createAdversarialFinding(t, s, db.FindingPending) // 默认 self_claim，四要素齐全
	defer s.m.pg.DeleteFinding(id)

	w := httptest.NewRecorder()
	s.adversarialReview(w, adversarialReq(id, `{"outcome":"agree","proposed_status":"confirmed","reason":"reviewer concurs"}`))
	if w.Code != 200 {
		t.Fatalf("agree-self-claim: status=%d body=%s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if !strings.Contains(body, `"disposition":"hold"`) {
		t.Fatalf("pure self_claim must be held, body=%s", body)
	}
	if !strings.Contains(body, "产出核验未通过") {
		t.Fatalf("reason should explain evidence gate, got %s", body)
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil || f == nil {
		t.Fatal(err)
	}
	if f.Status != db.FindingPending {
		t.Fatalf("pure self_claim must stay pending, got %q", f.Status)
	}
}

func TestAdversarialReviewDisagreeRetest(t *testing.T) {
	s := adversarialReviewServer(t)
	id := createAdversarialFinding(t, s, db.FindingConfirmed)
	defer s.m.pg.DeleteFinding(id)
	if err := s.m.pg.SetFindingEvidenceGrade(id, db.EvidenceGradeRemoteVerified); err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	s.adversarialReview(w, adversarialReq(id, `{"outcome":"disagree","proposed_status":"confirmed","reason":"reviewer contests"}`))
	if w.Code != 200 {
		t.Fatalf("disagree: status=%d body=%s", w.Code, w.Body.String())
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil || f == nil {
		t.Fatal(err)
	}
	if f.Status != db.FindingPending {
		t.Fatalf("disagree should retest to pending, got %q", f.Status)
	}
	if f.EvidenceGrade != db.EvidenceGradeSelfClaim {
		t.Fatalf("disagree should reset grade to self_claim, got %q", f.EvidenceGrade)
	}
}

func TestAdversarialReviewInconclusiveHold(t *testing.T) {
	s := adversarialReviewServer(t)
	id := createAdversarialFinding(t, s, db.FindingPending)
	defer s.m.pg.DeleteFinding(id)

	w := httptest.NewRecorder()
	s.adversarialReview(w, adversarialReq(id, `{"outcome":"inconclusive","proposed_status":"confirmed","reason":"reviewer cannot decide"}`))
	if w.Code != 200 {
		t.Fatalf("inconclusive: status=%d body=%s", w.Code, w.Body.String())
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil || f == nil {
		t.Fatal(err)
	}
	if f.Status != db.FindingPending {
		t.Fatalf("inconclusive should hold original status, got %q", f.Status)
	}
}

// TestAdversarialReviewRunNoExecutor 不依赖 DB：未配置 Review Agent 执行器 → 409。
func TestAdversarialReviewRunNoExecutor(t *testing.T) {
	s := &Server{} // 无 m.pg、无 executor
	req := httptest.NewRequest("POST", "/api/exploration/findings/1/adversarial-review/run",
		strings.NewReader(`{"proposed_status":"confirmed"}`))
	req.SetPathValue("id", "1")
	w := httptest.NewRecorder()
	s.adversarialReviewRun(w, req)
	if w.Code != 409 {
		t.Fatalf("no executor: status=%d body=%s", w.Code, w.Body.String())
	}
}

// TestAdversarialReviewRunWithStubExecutor 注入 stub executor 跑通 run 端点（需 DB）。
func TestAdversarialReviewRunWithStubExecutor(t *testing.T) {
	s := adversarialReviewServer(t)
	id := createAdversarialFinding(t, s, db.FindingPending)
	defer s.m.pg.DeleteFinding(id)
	s.adversarialExecutor = func(_ context.Context, _ int64, _ string) (string, string, error) {
		return db.ReviewOutcomeDisagree, "reviewer contests", nil
	}
	w := httptest.NewRecorder()
	s.adversarialReviewRun(w, adversarialReq(id, `{"proposed_status":"confirmed"}`))
	if w.Code != 200 {
		t.Fatalf("run: status=%d body=%s", w.Code, w.Body.String())
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil || f == nil {
		t.Fatal(err)
	}
	if f.Status != db.FindingPending || f.EvidenceGrade != db.EvidenceGradeSelfClaim {
		t.Fatalf("run disagree should retest: status=%q grade=%q", f.Status, f.EvidenceGrade)
	}
}

func createAdversarialFinding(t *testing.T, s *Server, status string) int64 {
	t.Helper()
	id, err := s.m.pg.AddFinding(0, 0, "adversarial-fixture", "test vuln", db.SeverityHigh, "summary", "evidence", "fixture", nil, "h.go:1", "a -> b", "前置", "影响")
	if err != nil {
		t.Fatal(err)
	}
	if status != "" && status != db.FindingPending {
		if _, err := s.m.pg.SetFindingsStatusBatch(t.Context(), []int64{id}, status); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

// TestReviewAgentPrompt 纯函数：prompt 应包含漏洞证据链四要素与待定性，并要求首行 verdict。
func TestReviewAgentPrompt(t *testing.T) {
	f := &db.DBFinding{
		ID: 42, Name: "测试注入", Severity: db.SeverityHigh, VulnClass: "sqli",
		Status: db.FindingPending, EvidenceGrade: db.EvidenceGradeSelfClaim,
		Summary: "参数未过滤直达 SQL", TriggerPoint: "h.go:1", DataFlow: "a -> db",
		ReproConditions: "POST /q with id=1'", Impact: "拖库",
	}
	p := reviewAgentPrompt(f, db.FindingConfirmed)
	for _, want := range []string{"42", "测试注入", "sqli", "参数未过滤直达 SQL", "a -> db", "POST /q with id=1'", "拖库", "proposed_status = confirmed", "agree", "disagree", "inconclusive"} {
		if !strings.Contains(p, want) {
			t.Errorf("prompt missing %q", want)
		}
	}
	if !strings.Contains(p, "对抗式评审") {
		t.Error("prompt should cite 对抗式评审")
	}
}

// TestAdversarialExecutorNilDB 不依赖 DB：nil pg 时执行器直接报错（守卫），不 panic。
func TestAdversarialExecutorNilDB(t *testing.T) {
	s := &Server{}
	exec := s.newAdversarialExecutor("https://peer/a2a", "tok", "reviewer")
	_, _, err := exec(t.Context(), 1, db.FindingConfirmed)
	if err == nil {
		t.Fatal("nil pg should error, not panic")
	}
	if !strings.Contains(err.Error(), "db 未就绪") {
		t.Fatalf("unexpected error: %v", err)
	}
}
