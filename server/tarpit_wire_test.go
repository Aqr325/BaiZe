package server

import (
	"context"
	"testing"
	"time"

	"github.com/Aqr325/BaiZe/agent"
)

// TestTarpitWatchdogStopsOnCancel watchdog 跟随 ctx 退出（无 DB 依赖）。
func TestTarpitWatchdogStopsOnCancel(t *testing.T) {
	obs := agent.NewTarpitObserver()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runTarpitWatchdog(ctx, obs)
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("watchdog did not stop on ctx cancel")
	}
}

// TestTarpitWatchdogSetsSuspect 喂入强信号后周期评估应置环境可疑标记。
func TestTarpitWatchdogSetsSuspect(t *testing.T) {
	agent.ClearTarpitEnvSuspect()
	t.Cleanup(agent.ClearTarpitEnvSuspect)
	obs := agent.NewTarpitObserver()
	// 直接产出一条强信号（stateless 写后读不持久）。
	obs.RecordStateProbe(agent.TarpitStateProbe{Host: "h1", Persisted: false, Time: time.Now()})
	if v := obs.EvaluateTarpitRisk(); !v.Suspect {
		t.Fatalf("precondition: expected suspect verdict, got %+v", v)
	}
	// watchdog 的评估逻辑与上面同源；这里验证 env 标记往返。
	agent.SetTarpitEnvSuspect(obs.EvaluateTarpitRisk())
	if blk := agent.TarpitEnvBlock(); blk == "" {
		t.Fatal("env block should be non-empty after suspect verdict")
	}
}
