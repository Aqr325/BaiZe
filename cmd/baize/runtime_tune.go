// runtime_tune.go — 进程级运行时调优：堆软上限 / GC 激进度 / 线程上限。
//
// 为什么需要它：本项目原本零调优，Go 默认 GOGC=100 意味着「活堆涨多少、总堆就允许
// 涨到两倍」，空闲时也按这个目标去留堆；GOMEMLIMIT 默认 0（无上限）意味着大负载下
// 堆可以一路涨到吃满物理内存；runtime.SetMaxThreads 默认 10000，极端情况下线程
// （每个 goroutine 阻塞在系统调用时占一个 OS 线程）能吃掉数个 GB 的线程栈内存。
//
// 三个旋钮全部可被环境变量覆盖，且都只影响 GC / 线程池行为——不改变任何外部接口、
// 数据结构、默认业务行为：
//
//	BAZE_MEM_LIMIT    堆软上限（字节）。0 = 不限（Go 默认）。默认 1GiB。
//	BAZE_GOGC         GC 触发百分比。默认 80（Go 默认 100）。-1 = 关闭 GC（危险）。
//	BAZE_MAX_THREADS  goroutine 可占用的 OS 线程上限。默认 2000（Go 默认 10000）。
//
// 注意：SetMemoryLimit 是**软**上限。超过它不会 OOM / panic，只是让 GC 自动变得
// 更积极（回收更多、更快）。所以在低内存机器上设一个较大的值也无害——GC 只是
// 提前一点开始干活；这是它和 SetGCPercent 的本质区别，也是我们敢给保守默认值的理由。
package main

import (
	"log"
	"os"
	"runtime/debug"
	"strconv"
)

// 三个默认值。取值原则：宁可偏保守也不要给生产埋雷，且都必须能被环境变量覆盖。
const (
	// defaultMemLimit 1GiB：作为「尖峰护栏」而非「运营目标」。正常运行时堆远达不到
	// 这里，GC 行为与默认完全一致；只有大负载（流量录制/归档解压）把堆顶上去时，
	// 才自动加压回收，避免堆一路涨到吃满物理内存。
	defaultMemLimit = int64(1 << 30)
	// defaultGOGC 80：比 Go 默认 100 更紧，稳态堆目标下降约 20%。对以「大多数时间
	// 空闲、偶尔跑任务」为主的部署形态，空闲期几乎没有额外 GC 成本（GC 只在分配时
	// 触发），代价集中在真正跑任务时——这是拿一点任务期 CPU 换常驻内存的明确取舍。
	defaultGOGC = 80
	// defaultMaxThreads 2000：Go 默认 10000 是给通用框架的。本服务并发源有限
	// （HTTP + SSE + pg 池 32 + 若干 agent loop），2000 富余很多，而把 10000 的
	// 线程栈内存暴露面收成 1/5。
	defaultMaxThreads = 2000
)

const (
	envMemLimit   = "BAZE_MEM_LIMIT"
	envGOGC       = "BAZE_GOGC"
	envMaxThreads = "BAZE_MAX_THREADS"
)

// runtimeSettings 解析环境变量，返回三个旋钮的生效值。
// 纯函数：不改任何全局状态，解析失败时回退默认值。拆成独立函数就是为了能单测。
func runtimeSettings() (memLimit int64, gcPercent, maxThreads int) {
	memLimit = defaultMemLimit
	if v := os.Getenv(envMemLimit); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			memLimit = n
		} else {
			log.Printf("[runtime] %s=%q 解析失败，回退默认 %d", envMemLimit, v, defaultMemLimit)
		}
	}
	gcPercent = defaultGOGC
	if v := os.Getenv(envGOGC); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			gcPercent = n
		} else {
			log.Printf("[runtime] %s=%q 解析失败，回退默认 %d", envGOGC, v, defaultGOGC)
		}
	}
	maxThreads = defaultMaxThreads
	if v := os.Getenv(envMaxThreads); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			maxThreads = n
		} else if err == nil {
			log.Printf("[runtime] %s=%q 无效（必须 > 0），回退默认 %d", envMaxThreads, v, defaultMaxThreads)
		} else {
			log.Printf("[runtime] %s=%q 解析失败，回退默认 %d", envMaxThreads, v, defaultMaxThreads)
		}
	}
	return memLimit, gcPercent, maxThreads
}

// tuneRuntime 应用运行时调优。必须在 run() 的最前面调用：这三个 API 都是全局的，
// 越晚调用，前面已经发生的分配就越多，调优的边际效果也越差。
//
// 返回生效值，便于启动日志与调用方断言。
func tuneRuntime() (memLimit int64, gcPercent, maxThreads int) {
	memLimit, gcPercent, maxThreads = runtimeSettings()

	debug.SetMemoryLimit(memLimit)
	debug.SetGCPercent(gcPercent)
	debug.SetMaxThreads(maxThreads)

	log.Printf("[runtime] 调优生效: 堆软上限=%dMB(%d B), GOGC=%d%%, MaxThreads=%d（可用 %s/%s/%s 覆盖）",
		memLimit>>20, memLimit, gcPercent, maxThreads, envMemLimit, envGOGC, envMaxThreads)
	return memLimit, gcPercent, maxThreads
}
