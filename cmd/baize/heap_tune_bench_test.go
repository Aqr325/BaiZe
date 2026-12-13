package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"
)

// ---- 公共分配模型 ----

type retainedState struct {
	m map[string][]byte
}

func newRetainedState(n int) *retainedState {
	r := &retainedState{m: make(map[string][]byte, n)}
	x := uint64(0x9E3779B97F4A7C15)
	for i := 0; i < n; i++ {
		x ^= x << 7
		x ^= x >> 9
		key := "agent-" + strconv.FormatUint(x&0xffff, 10) + "-" + strconv.Itoa(i)
		buf := make([]byte, 128+int(x&0xff))
		for j := range buf {
			buf[j] = byte(x >> (j % 8))
		}
		r.m[key] = buf
	}
	return r
}

func burst(x *uint64) []byte {
	*x = *x*6364136223846793005 + 1442695040888963407
	payload := map[string]any{
		"id":    int(*x % 100000),
		"name":  "task-" + strconv.FormatUint(*x%10000, 10),
		"tags":  []string{"finding", "asset", "traffic", "evidence"},
		"score": float64(*x%1000) / 10.0,
	}
	b, _ := json.Marshal(payload)
	out := make([]byte, 0, len(b)+64)
	out = append(out, "prefix:"...)
	out = append(out, b...)
	out = append(out, []byte(strconv.Itoa(int(*x%997)))...)
	return out
}

func applyGCConfig(memLimit int64, gcPercent int) {
	debug.SetMemoryLimit(memLimit)
	debug.SetGCPercent(gcPercent)
}

// runWorkload 在独立堆里跑驻留状态 + 突发负载，逐点采样 live heap 与 GC 次数。
func runWorkload(cfg string) {
	memLimit := int64(0)
	gcPercent := 100
	switch cfg {
	case "tuned":
		memLimit, gcPercent = 1<<30, 80
	case "gogc80": // 只改 GOGC，隔离其影响
		memLimit, gcPercent = 0, 80
	case "limit1g": // 只加内存上限，隔离其影响
		memLimit, gcPercent = 1<<30, 100
	}
	applyGCConfig(memLimit, gcPercent)

	_ = newRetainedState(4000)
	runtime.GC()
	time.Sleep(30 * time.Millisecond)

	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	baseCycles := mem.NumGC
	peakHeap := mem.HeapAlloc

	var sink []byte
	var x uint64 = 1
	for i := 0; i < 600; i++ {
		for j := 0; j < 200; j++ {
			sink = burst(&x)
		}
		if i%50 == 0 {
			time.Sleep(5 * time.Millisecond)
			runtime.ReadMemStats(&mem)
			if mem.HeapAlloc > peakHeap {
				peakHeap = mem.HeapAlloc
			}
		}
	}
	_ = sink

	runtime.GC()
	time.Sleep(30 * time.Millisecond)
	runtime.ReadMemStats(&mem)

	fmt.Printf("CFG=%s memlimit=%dMB gogc=%d%% steadyHeap=%.1fMB peakHeap=%.1fMB heapSys=%.1fMB gcCycles=%d\n",
		cfg, memLimit>>20, gcPercent,
		float64(mem.HeapAlloc)/(1<<20), float64(peakHeap)/(1<<20), float64(mem.HeapSys)/(1<<20),
		mem.NumGC-baseCycles)
}

// TestHeapProfileWorker 是子进程入口。
func TestHeapProfileWorker(t *testing.T) {
	cfg := os.Getenv("HEAP_CFG")
	if cfg == "" {
		cfg = "default"
	}
	runWorkload(cfg)
}

// TestHeapTuneBench 以四个子进程（各自全新堆）对比：默认 / 只改 GOGC / 只加内存上限 /
// 全部调优。把两个旋钮拆开，才能把「谁真正降了 GC 循环」归因清楚。
// 运行：go test ./cmd/baize/ -run TestHeapTuneBench -v
func TestHeapTuneBench(t *testing.T) {
	if os.Getenv("HEAP_CFG") != "" {
		t.Skip("worker")
	}
	fmt.Println("=== 运行时调优效果（子进程隔离，同一分配模型，仅 GC 配置不同）===")
	results := map[string]string{}
	for _, cfg := range []string{"default", "gogc80", "limit1g", "tuned"} {
		cmd := exec.Command(os.Args[0], "-test.run=TestHeapProfileWorker", "-test.v")
		cmd.Env = append(os.Environ(), "HEAP_CFG="+cfg)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("worker %s: %v\n%s", cfg, err, out)
		}
		for _, line := range strings.Split(string(out), "\n") {
			if strings.HasPrefix(line, "CFG=") {
				fmt.Println("  " + line)
				results[cfg] = line
			}
		}
	}
	if len(results) != 4 {
		t.Fatalf("未采集到四组结果: %v", results)
	}
}
