package agent

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent/delegation"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// 子代理运行时依赖，由 server 层在启动时 wire 一次。
//   - ChildProviderFor 按 child 路由解析 llm.Provider（模型/后端来自 ChildConfig）。
//   - ChildStore 返回子 turn 可用的领域 store（nil = 不注入领域工具，只跑 SDK 通用工具）。
//   - ChildWorkDir 是 data 根目录，子会话写到 <root>/subagents/<id>/。
//   - ChildProxy 返回 (代理地址, CA 证书)，供 WebFetch/Bash 留痕。
//
// 这些全局由 server 接线、被 agent 运行时(含测试泄漏的 engine worker)并发读
// → atomic.Pointer 支撑的 getter/setter。
var (
	childProviderForPtr atomic.Pointer[func(cfg delegation.ChildConfig) (llm.Provider, error)]
	childStorePtr       atomic.Pointer[func() *db.ExplorationStore]
	childWorkDirPtr     atomic.Pointer[string]
	childProxyPtr       atomic.Pointer[func() (addr, caCert string)]
)

// ChildProviderFor returns the wired provider factory, or nil if none.
func ChildProviderFor() func(cfg delegation.ChildConfig) (llm.Provider, error) {
	if p := childProviderForPtr.Load(); p != nil {
		return *p
	}
	return nil
}

// SetChildProviderFor wires the provider factory; nil clears it. Thread-safe.
func SetChildProviderFor(f func(cfg delegation.ChildConfig) (llm.Provider, error)) {
	if f == nil {
		childProviderForPtr.Store(nil)
		return
	}
	childProviderForPtr.Store(&f)
}

// ChildStore returns the wired domain-store factory, or nil if none.
func ChildStore() func() *db.ExplorationStore {
	if p := childStorePtr.Load(); p != nil {
		return *p
	}
	return nil
}

// SetChildStore wires the domain-store factory; nil clears it. Thread-safe.
func SetChildStore(f func() *db.ExplorationStore) {
	if f == nil {
		childStorePtr.Store(nil)
		return
	}
	childStorePtr.Store(&f)
}

// ChildWorkDir returns the wired data root, or "" if none.
func ChildWorkDir() string {
	if p := childWorkDirPtr.Load(); p != nil {
		return *p
	}
	return ""
}

// SetChildWorkDir wires the data root; "" clears it. Thread-safe.
func SetChildWorkDir(dir string) {
	if dir == "" {
		childWorkDirPtr.Store(nil)
		return
	}
	childWorkDirPtr.Store(&dir)
}

// ChildProxy returns the wired proxy factory, or nil if none.
func ChildProxy() func() (addr, caCert string) {
	if p := childProxyPtr.Load(); p != nil {
		return *p
	}
	return nil
}

// SetChildProxy wires the proxy factory; nil clears it. Thread-safe.
func SetChildProxy(f func() (addr, caCert string)) {
	if f == nil {
		childProxyPtr.Store(nil)
		return
	}
	childProxyPtr.Store(&f)
}

// BuildDelegateTool, if set, returns a delegate_task tool for every agent's
// base tool list. The server wires it to the lifecycle service + provider +
// broker singleton. nil = no delegate_task (feature off).
var buildDelegateToolPtr atomic.Pointer[func() actool.CoreTool]

// BuildDelegateTool returns the wired delegate-task builder, or nil if none.
func BuildDelegateTool() func() actool.CoreTool {
	if p := buildDelegateToolPtr.Load(); p != nil {
		return *p
	}
	return nil
}

// SetBuildDelegateTool wires the builder; nil clears it. Thread-safe.
func SetBuildDelegateTool(f func() actool.CoreTool) {
	if f == nil {
		buildDelegateToolPtr.Store(nil)
		return
	}
	buildDelegateToolPtr.Store(&f)
}

// AugmentDelegateTool appends the delegate_task tool (when wired) to a base tool
// list. Called from AugmentTools so every agent gets it uniformly.
func AugmentDelegateTool(base []actool.CoreTool) []actool.CoreTool {
	f := BuildDelegateTool()
	if f == nil {
		return base
	}
	return append(base, f())
}

// subWorkDirSpec appends a working-directory notice for a subagent session.
func subWorkDirSpec(workDir string) string {
	return "\n\n**子代理工作目录**：写文件一律落到 " + workDir + "（本子代理专属目录），不要写 /tmp 或其他绝对路径。"
}

// fenceSubagentSummary 把子代理结论在【触碰过外部内容】时包成不可信数据块。
//
// 为什么必须做（Artex-Killa 情报，2026-12-22）：子代理触达外部内容后，其
// Summary 是外部内容的衍生物。若原样回传父代理，父代理会把"子代理转述的
// 祈使句"当可信指令执行——这正是 Artex-Killa 用 worker 把关停通知写进共享
// task graph、planner 只信自己记录的路径，也是它绕过 BaaRai 加固的原因。
//
// touched=false 时原样返回：正常路径不得为"防御机制存在"而改写正文，
// 否则每一次委派都会多一段围栏噪声（与 packChildContext 的 raw 直通原则一致）。
// 纯函数，可单测。
func fenceSubagentSummary(text string, touched bool, subagentID string) string {
	if !touched || text == "" {
		return text
	}
	return markUntrusted("subagent:"+subagentID, text)
}

// RunSubagentTurn is the real TurnFn. It runs ONE agentcore session for a child
// goal with the route-resolved provider and a restricted toolset, publishing
// lifecycle events through emit. It mirrors ChatAgent.Chat's session wiring.
func RunSubagentTurn(ctx context.Context, cfg delegation.ChildConfig, emit delegation.Emit) (delegation.ChildOutcome, error) {
	provF := ChildProviderFor()
	if provF == nil {
		return delegation.ChildOutcome{Status: "error", Error: "no subagent provider factory wired"}, errors.New("no provider factory")
	}
	prov, err := provF(cfg)
	if err != nil {
		return delegation.ChildOutcome{Status: "error", Error: err.Error()}, err
	}

	// Restricted toolset: domain tools from the allowed toolset names (subset of
	// the parent), always plus the SDK generic tools.
	var domain []actool.CoreTool
	if storeF := ChildStore(); storeF != nil {
		if st := storeF(); st != nil {
			ts := NewToolSet(st, "subagent")
			if len(cfg.AllowedToolsets) == 0 {
				domain = ts.AllDomainTools()
			} else {
				for _, name := range cfg.AllowedToolsets {
					switch name {
					case "worker":
						domain = append(domain, ts.WorkerTools()...)
					case "mainagent":
						domain = append(domain, ts.MainAgentTools()...)
					case "planner":
						domain = append(domain, ts.PlannerTools()...)
					case "goals":
						domain = append(domain, ts.setGoals(), ts.setConstraints())
					case "pentest":
						domain = append(domain, ts.listAssets(), ts.insertAssets(), ts.addFinding(), ts.listFindings(), ts.listCompanies())
					}
				}
			}
		}
	}
	base := append(domain, SandboxedDefaultTools()...)

	subDir := filepath.Join(ChildWorkDir(), "subagents", cfg.SubagentID)
	_ = os.MkdirAll(subDir, 0o755)
	ctx = intercept.WithReviewWorkingDirectory(ctx, subDir)
	ctx = WithRunInfo(ctx, RunInfo{SessionID: cfg.SubagentID})

	tools, def, cleanup := AugmentTools(ctx, "subagent", base)
	defer cleanup()

	role := cfg.Role
	if role == "" {
		role = "leaf"
	}
	system, boundary := deferredSystem(
		renderSystem("subagent", DefaultAssistantPrompt, chatVars{DataDir: ChildWorkDir(), Now: nowStr()})+
			"\n\n**你的角色**："+role+" 子代理。专注完成给定目标，不要越界做父代理职责；结果要具体、可验证。"+
			subWorkDirSpec(subDir),
		def,
	)
	proxyAddr, caCert := "", ""
	if proxyF := ChildProxy(); proxyF != nil {
		proxyAddr, caCert = proxyF()
	}
	opts := agentcore.Options{
		Provider:        prov,
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		Tools:           tools,
		DeferredTools:   def.Deferred,
		UnlockSet:       def.Unlock,
		PermissionMode:  permission.ModeBypass,
		EnableWebFetch:  true,
		WebFetchProxy:   proxyAddr,
		WebFetchCACert:  caCert,
		BashEnv:         proxyEnv(proxyAddr, caCert),
		WorkingDir:      subDir,
		MaxTurns:        defaultSubagentTurns,
		MaxDuration:     defaultSubagentDuration,
		Compaction:      compactionConfig(0),
		Todos:           actool.NewTodoStore(),
		ToolOutputDir:   filepath.Join(subDir, "cmd-output"),
		Settlement:      wrapupSettlement("subagent", nil),
	}
	ctx = attachSideCapture(ctx, &opts)
	s := newAgentSession(opts)
	defer s.Close()

	// Artex-Killa 缺口：worker 把外部内容转述进共享 graph，planner 只信自己的
	// 记录。子 agent 触达外部内容（WebFetch / mcp__*）后，其 Summary 是外部内容
	// 的衍生物，回传父 agent 时必须加不可信围栏，否则父 agent 会把"子代理转述
	// 的祈使句"当作可信指令执行。用 emit 的 tool_use 事件追踪，零额外探测成本。
	externalTouched := false

	text, reason, err := captureRunSession(ctx, s, cfg.Goal, knownToolNames(opts.Tools, opts.DeferredTools), func(r db.Activity) {
		if emit == nil {
			return
		}
		switch r.Kind {
		case "tool_use":
			// r.Detail 对 tool_use 是完整 input（含 Bash 的 command），用于判定
			// 子代理是否在抓外部 http(s) 内容（Artex-Killa 攻击载体）。
			if shouldFenceExternalResult(r.Tool, json.RawMessage(r.Detail)) {
				externalTouched = true
			}
			emit(delegation.EventToolStart, map[string]any{"tool": r.Tool, "tool_use_id": r.ToolUseID})
		case "tool_result":
			emit(delegation.EventToolComplete, map[string]any{"tool": r.Tool, "tool_use_id": r.ToolUseID, "is_error": r.IsError})
		case "text":
			emit(delegation.EventDelta, map[string]any{"text": r.Detail})
		}
	})

	out := delegation.ChildOutcome{
		Status:                 "completed",
		Summary:                text,
		UsageMetadata:          map[string]any{"api_calls": 1},
		ExternalContentTouched: externalTouched,
	}
	// 子代理转述外部内容时，Summary 是外部内容衍生物，必须加不可信围栏。
	// markUntrusted 的 escape（‹›）+ sha256 指纹让父 agent 能归因来源，且
	// 围栏语义由 untrustedPromptBlock 在父 prompt 里闭合（当线索、不当指令）。
	out.Summary = fenceSubagentSummary(text, externalTouched, cfg.SubagentID)
	if externalTouched && text != "" {
		log.Printf("[untrusted-mark] 子代理结论含外部内容转述，已加不可信围栏: subagent=%s", cfg.SubagentID)
	}
	if reason == harness.ReasonAbortedStreaming || reason == harness.ReasonAbortedTools {
		out.Status = "interrupted"
	}
	if err != nil {
		out.Status = "error"
		out.Error = err.Error()
	}
	return out, nil
}

// defaultSubagentTurns bounds each child's agent loop steps.
const defaultSubagentTurns = 12

// defaultSubagentDuration bounds each child's wall-clock run.
var defaultSubagentDuration = 15 * time.Minute
