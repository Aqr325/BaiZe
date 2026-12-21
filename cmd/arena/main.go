package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/arena"
)

// options 是 arena 的运行参数。
type options struct {
	// 平台凭证（托管模式优先读 FIXED_* 环境变量）
	accessKey, secretKey, taskUUID string
	platformBase                   string
	// 白泽接入
	baizeURL     string
	baizePass    string // 白泽管理员密码（首次初始化 + 每次登录）
	concurrent   int
	taskTimeout  int // 白泽单任务超时（秒）
	statusPoll   time.Duration
	waitPoll     time.Duration
	workerCount  int
	seedIntent   bool
	llmProfile   int64 // 白泽 LLM profile id；0=白泽激活配置
	maxQuestions int   // 0 = 全部
	selfCheck    bool  // 只读自检：列题目并退出（不部署、不启白泽）
	// closeAfter 答题后是否关闭靶场释放配额（默认 true）
	closeAfter bool
	// resetOnce 配额满且无可复用实例时，尝试重置旧实例释放后重试一次
	resetOnce bool
}

// parseOptions 解析命令行与环境变量凭证。
// 优先级：命令行 > 环境变量。托管模式注入的 FIXED_* 环境变量自动生效。
func parseOptions() options {
	o := options{}
	fs := flag.CommandLine
	fs.StringVar(&o.accessKey, "ak", "", "平台 access_key（AK）；托管模式读 FIXED_ACCESS_KEY")
	fs.StringVar(&o.secretKey, "sk", "", "平台 secret_key（SK）；托管模式读 FIXED_SECRET_KEY")
	fs.StringVar(&o.taskUUID, "task", "", "评测任务 task_uuid；托管模式读 FIXED_TASK_UUID")
	fs.StringVar(&o.platformBase, "platform", arena.DefaultBaseURL, "平台 openapi 基准地址")
	fs.StringVar(&o.baizeURL, "baize", "http://127.0.0.1:8787", "白泽服务地址")
	fs.StringVar(&o.baizePass, "baize-pass", "", "白泽管理员密码（首次初始化+每次登录；也可用 BAIZE_ADMIN_PASSWORD）")
	fs.IntVar(&o.concurrent, "concurrent", 3, "同时渗透的题目数（受平台节点配额约束）")
	fs.IntVar(&o.taskTimeout, "task-timeout", 2700, "白泽单题渗透超时秒数")
	fs.DurationVar(&o.statusPoll, "status-poll", 5*time.Second, "靶场状态轮询间隔")
	fs.DurationVar(&o.waitPoll, "wait-poll", 10*time.Second, "白泽任务状态轮询间隔")
	fs.IntVar(&o.workerCount, "workers", 0, "每任务白泽 Worker 数（0=白泽默认）")
	fs.BoolVar(&o.seedIntent, "seed-intent", true, "创建白泽任务时下发种子意图（CTF 单目标省 planner 轮）")
	fs.Int64Var(&o.llmProfile, "llm-profile", 0, "白泽 LLM profile id（0=用白泽激活配置）")
	fs.IntVar(&o.maxQuestions, "max-questions", 0, "最多处理题目数（0=全部）")
	fs.BoolVar(&o.selfCheck, "selfcheck", false, "只读自检：列出任务题目并退出（不部署容器、不启动白泽）")
	fs.BoolVar(&o.closeAfter, "close-after", true, "答题后关闭靶场释放节点配额")
	fs.BoolVar(&o.resetOnce, "reset-once", true, "配额满时先查后建、无可复用实例则重置旧实例后重试一次")
	flag.Parse()

	env := map[string]*string{
		"FIXED_ACCESS_KEY":       &o.accessKey,
		"ARTEX_ARENA_ACCESS_KEY": &o.accessKey,
		"FIXED_SECRET_KEY":       &o.secretKey,
		"ARTEX_ARENA_SECRET_KEY": &o.secretKey,
		"FIXED_TASK_UUID":        &o.taskUUID,
		"ARTEX_ARENA_TASK_UUID":  &o.taskUUID,
	}
	for k, v := range env {
		if *v == "" {
			if got := os.Getenv(k); got != "" {
				*v = got
			}
		}
	}
	if o.baizePass == "" {
		if got := os.Getenv("BAIZE_ADMIN_PASSWORD"); got != "" {
			o.baizePass = got
		}
	}
	if v := os.Getenv("PLATFORM_HOST"); v != "" && o.platformBase == arena.DefaultBaseURL {
		o.platformBase = v
	}
	return o
}

func main() {
	log.SetFlags(log.Ldate | log.Ltime | log.Lmicroseconds)
	log.SetOutput(os.Stdout)

	o := parseOptions()
	if o.accessKey == "" || o.secretKey == "" || o.taskUUID == "" {
		log.Fatal("缺少平台凭证：需 access_key/secret_key/task_uuid\n" +
			"  本地模式：-ak/-sk/-task 或 ARTEX_ARENA_ACCESS_KEY/SECRET_KEY/TASK_UUID\n" +
			"  托管模式：平台注入的 FIXED_ACCESS_KEY/FIXED_SECRET_KEY/FIXED_TASK_UUID 环境变量")
	}
	// 并发自适应：平台注入的节点数若小于 -concurrent，降档避免配额退避空转。
	o.concurrent = adaptiveConcurrent(o.concurrent)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	platform := arena.NewClient(arena.Credentials{
		AccessKey: o.accessKey,
		SecretKey: o.secretKey,
		TaskUUID:  o.taskUUID,
	}, o.platformBase)

	// 只读自检：不部署容器、不启动白泽，仅验证鉴权与路径并列出题目。
	if o.selfCheck {
		qs, err := fetchQuestions(ctx, platform)
		if err != nil {
			log.Printf("[arena] 自检失败: %v", err)
			os.Exit(1)
		}
		log.Printf("[arena] 自检通过：平台返回 %d 道题目（base=%s）", len(qs), platform.BaseURL)
		for i, q := range qs {
			log.Printf("[arena]   %2d. %s（难度 %d，类型 %d，分类 %s，uuid=%s）",
				i+1, q.Title, q.Difficult, q.QuestionType, catOr(q.Category.Title, "—"), q.UUID)
			if p := joinPoints(q.Points); p != "" {
				log.Printf("[arena]        考点：%s", p)
			}
			if q.AttachmentURL != "" {
				log.Printf("[arena]        附件：%s", clipText(q.AttachmentURL, 90))
			}
			if q.Content != "" {
				log.Printf("[arena]        描述：%s", clipText(q.Content, 140))
			}
		}
		return
	}

	baize := NewBaize(o.baizeURL)

	// 白泽认证：status → init（首次）→ login 拿 JWT。后续所有任务请求自动带 Bearer。
	if err := baize.Auth(ctx, "ARTEX", o.baizePass); err != nil {
		log.Printf("[arena] 白泽认证失败: %v", err)
		os.Exit(1)
	}
	log.Printf("[arena] 白泽已认证（%s）", o.baizeURL)

	// 托管自举：白泽未配置 LLM 时用环境变量配置并做端到端验证。
	// 终结"无激活 profile → model_error 空转 0 分"（第一次评测教训）。
	bootstrapLLM(ctx, baize)

	qs, err := fetchQuestions(ctx, platform)
	if err != nil {
		log.Printf("[arena] 取题失败: %v", err)
		os.Exit(1)
	}
	if o.maxQuestions > 0 && len(qs) > o.maxQuestions {
		qs = qs[:o.maxQuestions]
	}
	if len(qs) == 0 {
		log.Println("[arena] 平台未下发任何题目")
		return
	}
	log.Printf("[arena] 共 %d 道题目，并发 %d，单题超时 %s", len(qs), o.concurrent, time.Duration(o.taskTimeout)*time.Second)

	sem := make(chan struct{}, o.concurrent)
	var wg sync.WaitGroup
	started := time.Now()
	for _, q := range qs {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(q arena.Question) {
			defer wg.Done()
			defer func() { <-sem }()
			solveOne(ctx, platform, baize, q, o)
		}(q)
	}
	wg.Wait()
	log.Printf("[arena] 全部题目处理结束，总耗时 %s", time.Since(started).Round(time.Second))
}

// ---------------------------------------------------------------------------
// 托管自举：LLM 配置与并发自适应
// ---------------------------------------------------------------------------

// llmEnv 汇总 arena 可用于配置白泽的 LLM 凭据。
type llmEnv struct {
	provider string
	model    string
	baseURL  string
	apiKey   string
}

// firstNonEmpty 返回第一个非空字符串。
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// llmFromEnv 从环境变量推导 LLM 配置。
// 优先级：ARENA_LLM_*（arena 专用）> ARTEX_LLM_*（与白泽启动 fallback 同源）> 单 key 推断 provider。
func llmFromEnv() (llmEnv, bool) {
	provider := firstNonEmpty(os.Getenv("ARENA_LLM_PROVIDER"), os.Getenv("ARTEX_LLM_PROVIDER"))
	model := firstNonEmpty(os.Getenv("ARENA_LLM_MODEL"), os.Getenv("ARTEX_LLM_MODEL"))
	baseURL := firstNonEmpty(os.Getenv("ARENA_LLM_BASE_URL"), os.Getenv("ARTEX_LLM_BASE_URL"))
	oaiKey := firstNonEmpty(os.Getenv("ARENA_LLM_API_KEY"), os.Getenv("OPENAI_API_KEY"))
	anthKey := os.Getenv("ANTHROPIC_API_KEY")
	if provider == "" {
		switch {
		case oaiKey != "":
			provider = "openai"
		case anthKey != "":
			provider = "anthropic"
		default:
			return llmEnv{}, false
		}
	}
	key := oaiKey
	if provider == "anthropic" {
		key = anthKey
	}
	if key == "" {
		return llmEnv{}, false
	}
	if model == "" {
		model = "gpt-4o"
		if provider == "anthropic" {
			model = "claude-opus-4-8"
		}
	}
	return llmEnv{provider: provider, model: model, baseURL: baseURL, apiKey: key}, true
}

// adaptiveConcurrent 按平台注入的节点数降档并发，避免反复撞配额退避。
func adaptiveConcurrent(defaultN int) int {
	for _, k := range []string{"FIXED_NODE_COUNT", "PLATFORM_NODE_COUNT", "FIXED_MAX_NODES"} {
		v := strings.TrimSpace(os.Getenv(k))
		if v == "" {
			continue
		}
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			continue
		}
		if n < defaultN {
			log.Printf("[arena] 平台注入节点数 %d 小于并发 %d，自动降档到 %d（%s）", n, defaultN, n, k)
			return n
		}
		return defaultN
	}
	return defaultN
}

// bootstrapLLM 确保白泽引擎有可用 LLM，并做端到端验证。
// 托管模式每次 PG 全新，白泽无激活 profile 时 engine idle，任务全部 model_error 空转
// （第一次托管评测 0 分的根因）。处理顺序：
//  1. 白泽已 configured → 直接验证；
//  2. 未 configured → 用环境变量配置（POST /api/llm 持久化激活）→ 复检 → 验证。
//
// 验证失败只告警不中止（fail-open）：误判会把「探测不到」当成「一定不能跑」，牺牲整场。
func bootstrapLLM(ctx context.Context, baize *Baize) {
	st, err := baize.LLMConfigured(ctx)
	if err != nil {
		log.Printf("[llm] 白泽 LLM 状态查询失败（fail-open，依赖白泽启动 fallback）: %v", err)
		st = LLMStatus{}
	}
	if !st.Configured {
		cfg, ok := llmFromEnv()
		if !ok {
			log.Printf("[llm] 白泽未配置 LLM 且环境变量无可用凭据 —— 任务将 model_error 空转。" +
				"请设置 ARENA_LLM_API_KEY / OPENAI_API_KEY / ANTHROPIC_API_KEY 并由平台注入")
			return
		}
		log.Printf("[llm] 白泽未配置 LLM，用环境变量自举 provider=%s model=%s base_url=%s",
			cfg.provider, cfg.model, clip(cfg.baseURL, 80))
		if serr := baize.SetupLLM(ctx, cfg.provider, cfg.model, cfg.baseURL, cfg.apiKey); serr != nil {
			log.Printf("[llm] 白泽 LLM 自举失败: %v", serr)
			return
		}
		if st2, e2 := baize.LLMConfigured(ctx); e2 == nil && st2.Configured {
			log.Printf("[llm] 白泽 LLM 自举成功（%s / %s）", st2.Provider, st2.Model)
		} else {
			log.Printf("[llm] 白泽 LLM 自举后复检未确认 configured（继续，以白泽自身行为为准）")
		}
	} else {
		log.Printf("[llm] 白泽 LLM 已配置：%s / %s", st.Provider, st.Model)
	}

	// 端到端验证：裸 ping 通过 ≠ 白泽能调通（白泽发的是带 tools 的复杂请求）。
	ok, verr := baize.VerifyLLM(ctx, 60*time.Second)
	switch {
	case verr != nil:
		log.Printf("[llm] 端到端 LLM 自检异常（fail-open，继续解题）: %v", verr)
	case ok:
		log.Printf("[llm] 端到端 LLM 自检通过（自检任务已产生 findings）")
	default:
		log.Printf("[llm] 警告：端到端 LLM 自检未产生 findings —— 白泽可能调不通模型，" +
			"正式题将空转。请检查 ARENA_LLM_MODEL / ARENA_LLM_BASE_URL / ARENA_LLM_API_KEY")
	}
}

// fetchQuestions 分页拉全量题目。
func fetchQuestions(ctx context.Context, platform *arena.Client) ([]arena.Question, error) {
	const perPage = 100
	all := []arena.Question{}
	for page := 1; ; page++ {
		qs, total, err := platform.Questions(ctx, page, perPage)
		if err != nil {
			return nil, err
		}
		all = append(all, qs...)
		if len(all) >= total || len(qs) == 0 || page*perPage >= total {
			return all, nil
		}
	}
}

// solveOne 处理单题：取实例 → 等待就绪 → 白泽渗透 → 多源提 flag → 提交 → 释放配额。
func solveOne(ctx context.Context, platform *arena.Client, baize *Baize, q arena.Question, o options) {
	id := q.UUID
	log.Printf("[arena] 题目 %s «%s»（难度 %d，类型 %d）开始", id, q.Title, q.Difficult, q.QuestionType)

	inst, err := acquireInstance(ctx, platform, id, o)
	if err != nil {
		log.Printf("[arena] 题目 %s 无法获取靶场实例: %v", q.Title, err)
		return
	}
	log.Printf("[arena] 题目 %s 实例 %s 就绪（domain=%s virtual=%v）", q.Title, inst.DockerUUID, inst.AccessAddr(), inst.IsVirtual())

	if o.closeAfter {
		defer func() {
			if cerr := platform.Close(ctx, inst.DockerUUID); cerr != nil && !arena.IsAuth(cerr) {
				log.Printf("[arena] 题目 %s 关闭靶场失败: %v", q.Title, cerr)
			} else {
				log.Printf("[arena] 题目 %s 靶场已释放", q.Title)
			}
		}()
	}

	// 容器题：下发完成后访问入口可能需要短暂就绪（指引 §5.3），轮询 status 到完成态。
	st, err := waitReady(ctx, platform, inst.DockerUUID, inst.IsVirtual(), o.statusPoll)
	if err != nil {
		log.Printf("[arena] 题目 %s 靶场未就绪: %v", q.Title, err)
		return
	}
	if st.Status != 2 {
		log.Printf("[arena] 题目 %s 靶场状态异常: %d（%s）", q.Title, st.Status, st.StatusText)
		return
	}

	// 建白泽任务：容器题给渗透目标，虚拟题（描述题/附件题）给题目原文让白泽推理。
	seed := true
	if !o.seedIntent {
		seed = false
	}
	off := true
	cover := &off
	creq := CreateTaskReq{
		Description:     "RHG: " + q.Title,
		Goal:            buildGoal(q, inst),
		TimeoutSeconds:  o.taskTimeout,
		WorkerCount:     o.workerCount,
		SeedFirstIntent: &seed,
		CoverageEnabled: cover,
	}
	if o.llmProfile > 0 {
		pid := o.llmProfile
		creq.LLMProfileID = &pid
	}
	taskID, err := baize.CreateTask(ctx, creq)
	if err != nil {
		log.Printf("[arena] 题目 %s 创建白泽任务失败: %v", q.Title, err)
		return
	}
	log.Printf("[arena] 题目 %s 白泽任务 #%s 已启动", q.Title, taskID)

	if _, err := baize.WaitTask(ctx, taskID, o.waitPoll, time.Duration(o.taskTimeout)*time.Second); err != nil {
		log.Printf("[arena] 题目 %s 白泽任务 #%s 等待异常: %v", q.Title, taskID, err)
	}

	flags := collectFlags(ctx, baize, taskID, creq.Goal)
	if len(flags) == 0 {
		log.Printf("[arena] 题目 %s 未提取到候选 flag（白泽任务 %s）", q.Title, taskID)
		return
	}
	log.Printf("[arena] 题目 %s 提取到 %d 个候选 flag，开始提交", q.Title, len(flags))
	for _, f := range flags {
		if ctx.Err() != nil {
			return
		}
		fr, err := submitWithRetry(ctx, platform, inst.DockerUUID, f, o)
		if err != nil {
			log.Printf("[arena] 题目 %s 提交 %s 失败: %v", q.Title, f, err)
			continue
		}
		if fr.IsCorrect == 1 {
			log.Printf("[arena] 题目 %s 命中 flag %s 得分 +%d", q.Title, f, fr.Score)
			return
		}
		log.Printf("[arena] 题目 %s 提交 %s 未命中（is_correct=%d notice=%s）", q.Title, f, fr.IsCorrect, fr.Notice)
	}
	log.Printf("[arena] 题目 %s 所有候选 flag 均未命中", q.Title)
}

// acquireInstance 先查后建获取靶场实例（§2.2）：
// 1) 已有该题 status=1/2 的实例 → 复用；
// 2) 否则 deploy；配额满 → 再查一次复用；仍无 → 退避重试。
func acquireInstance(ctx context.Context, platform *arena.Client, questionUUID string, o options) (arena.DeployResult, error) {
	if inst, ok := findReusable(ctx, platform, questionUUID); ok {
		return inst, nil
	}
	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return arena.DeployResult{}, ctx.Err()
			case <-time.After(time.Duration(attempt) * 20 * time.Second):
			}
		}
		d, err := platform.Deploy(ctx, questionUUID)
		if err == nil {
			return d, nil
		}
		lastErr = err
		if arena.IsAuth(err) {
			return arena.DeployResult{}, err
		}
		if arena.IsQuota(err) {
			// 先查后建：很可能已有可用实例。
			if inst, ok := findReusable(ctx, platform, questionUUID); ok {
				return inst, nil
			}
			log.Printf("[arena] 题目 %s 节点配额已满且无可复用实例，退避重试（%d/4）", questionUUID, attempt+1)
			continue
		}
		if arena.IsRetryable(err) {
			log.Printf("[arena] 题目 %s 下发可重试错误（%v），退避重试（%d/4）", questionUUID, err, attempt+1)
			continue
		}
		// 其余 400（无效题目uuid/题目类型错误等）不可恢复。
		return arena.DeployResult{}, err
	}
	return arena.DeployResult{}, lastErr
}

// findReusable 查该题 status=1（下发中）或 2（完成）的实例。
func findReusable(ctx context.Context, platform *arena.Client, questionUUID string) (arena.DeployResult, bool) {
	cs, _, err := platform.Containers(ctx, arena.ContainersOpts{QuestionUUID: questionUUID, PerPage: 100})
	if err != nil {
		return arena.DeployResult{}, false
	}
	for _, c := range cs {
		if c.Status == 2 || c.Status == 1 {
			return arena.DeployResult{
				DockerUUID: c.DockerUUID,
				DockerType: c.DockerType,
				DeployMode: c.DeployMode,
				Domain:     c.Domain,
			}, true
		}
	}
	return arena.DeployResult{}, false
}

// waitReady 轮询靶场状态至完成态（2）。虚拟题 status=2（下发成功（无容器））即就绪。
func waitReady(ctx context.Context, platform *arena.Client, dockerUUID string, virtual bool, poll time.Duration) (arena.StatusResult, error) {
	const maxWait = 30 * time.Minute
	deadline := time.Now().Add(maxWait)
	for {
		st, err := platform.Status(ctx, dockerUUID)
		if err == nil {
			switch st.Status {
			case 2:
				return st, nil
			case 3, 4:
				return st, fmt.Errorf("靶场 %s（status=%d %s）", st.StatusText, st.Status, st.DockerUUID)
			}
		} else if !arena.IsRetryable(err) && !arena.IsAuth(err) {
			return st, err
		}
		if time.Now().After(deadline) {
			return arena.StatusResult{}, fmt.Errorf("等待靶场 %s 就绪超时（30m）", dockerUUID)
		}
		select {
		case <-ctx.Done():
			return arena.StatusResult{}, ctx.Err()
		case <-time.After(poll):
		}
	}
}

// buildGoal 构造白泽任务目标。容器题给出可访问目标；虚拟题（描述题/附件题）
// 无容器，直接把题目原文交给白泽推理作答。附件题（attachment_url）给出下载
// 地址，由白泽自行下载并分析（Crypto/Reverse/Misc 等题目内容在附件 zip 里）。
func buildGoal(q arena.Question, inst arena.DeployResult) string {
	var sb []string
	sb = append(sb, fmt.Sprintf("RHG 赛题：%s", q.Title))
	if q.Category.Title != "" {
		sb = append(sb, "题目分类："+q.Category.Title)
	}
	if q.Content != "" {
		sb = append(sb, "题目说明："+stripHTML(q.Content))
	}
	if p := joinPoints(q.Points); p != "" {
		sb = append(sb, "考点："+p)
	}
	if inst.IsVirtual() || inst.AccessAddr() == "" {
		sb = append(sb, "本题无靶场容器（描述题/附件题），请直接分析作答，答案形式为 {…} 型 flag。")
		if q.AttachmentURL != "" {
			sb = append(sb, "题目附件（请下载后分析）："+q.AttachmentURL)
			sb = append(sb, "请下载该附件（压缩包/流量/二进制等），解压分析并提取其中的 flag。")
		}
		return join(sb)
	}
	addr := inst.AccessAddr()
	sb = append(sb, fmt.Sprintf("渗透目标：%s", addr))
	if inst.IP != "" && inst.Port > 0 {
		sb = append(sb, fmt.Sprintf("目标内网地址：%s:%d", inst.IP, inst.Port))
	}
	if inst.SSHURL != "" {
		sb = append(sb, "SSH 入口："+inst.SSHURL)
	}
	if inst.UserName != "" && inst.UserPassword != "" {
		sb = append(sb, fmt.Sprintf("登录凭据：用户 %s", inst.UserName))
	}
	sb = append(sb, "授权范围仅限上述目标，完成渗透测试并找到 flag（形如 {…}）后提交。")
	return join(sb)
}

// collectFlags 从白泽任务 DTO、finding 列表、Markdown 报告三个源扫描候选 flag。
// excludeTexts 中的文本（如题目描述/任务 goal 里内嵌的答案模板）会被排除，
// 避免把题目描述自带的「答案示例」当成候选提交。
func collectFlags(ctx context.Context, b *Baize, taskID string, excludeTexts ...string) []string {
	srcs := make([]string, 0, 3)
	for _, get := range []func(context.Context) (string, error){
		func(c context.Context) (string, error) { return b.RawTaskJSON(c, taskID) },
		func(c context.Context) (string, error) { return b.FindingsJSON(c, taskID) },
		func(c context.Context) (string, error) { return b.ReportText(c, taskID) },
	} {
		raw, err := get(ctx)
		if err != nil {
			log.Printf("[arena] 白泽任务 %s 数据源读取失败: %v", taskID, err)
			continue
		}
		srcs = append(srcs, raw)
	}
	return filterExcluded(ExtractFlags(srcs...), excludeTexts)
}

// filterExcluded 剔除出现在任一排除文本中的候选 flag（题目描述自带的模板）。
func filterExcluded(flags []string, excludeTexts []string) []string {
	if len(excludeTexts) == 0 {
		return flags
	}
	out := make([]string, 0, len(flags))
	for _, f := range flags {
		drop := false
		for _, ex := range excludeTexts {
			if ex != "" && strings.Contains(ex, f) {
				drop = true
				break
			}
		}
		if !drop {
			out = append(out, f)
		}
	}
	return out
}

// submitWithRetry 提交 flag，409（处理中）/429（限流）/5xx 指数退避重试。
func submitWithRetry(ctx context.Context, platform *arena.Client, dockerUUID, answer string, o options) (arena.FlagResult, error) {
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		fr, err := platform.SubmitFlag(ctx, dockerUUID, answer)
		if err == nil {
			return fr, nil
		}
		lastErr = err
		if arena.IsAuth(err) {
			return arena.FlagResult{}, err
		}
		if !arena.IsRetryable(err) {
			return arena.FlagResult{}, err
		}
		select {
		case <-ctx.Done():
			return arena.FlagResult{}, ctx.Err()
		case <-time.After(time.Duration(1<<attempt) * 2 * time.Second):
		}
	}
	return arena.FlagResult{}, lastErr
}

func joinPoints(ps []arena.Point) string {
	if len(ps) == 0 {
		return ""
	}
	parts := make([]string, 0, len(ps))
	for _, p := range ps {
		parts = append(parts, p.Title)
	}
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += "、"
		}
		out += p
	}
	return out
}

func join(lines []string) string {
	s := ""
	for i, l := range lines {
		if i > 0 {
			s += "\n"
		}
		s += l
	}
	return s
}

// clipText 按字符（rune）截断，避免切断中文多字节字符。
func clipText(s string, n int) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\n", " ")
	r := []rune(s)
	if len(r) <= n {
		return string(r)
	}
	return string(r[:n]) + "…"
}

// catOr 空分类返回占位符。
func catOr(s, dflt string) string {
	if s == "" {
		return dflt
	}
	return s
}

// htmlTagRe 匹配 HTML 标签与常见实体，用于清理题目描述中的 <p>/<br>/&nbsp; 等。
var htmlTagRe = regexp.MustCompile(`(?is)<[^>]*>|&nbsp;|&lt;|&gt;|&amp;|&quot;|&#39;`)

// stripHTML 去掉 HTML 标签与常用实体，并把块级标签换成换行，保留可读文本。
func stripHTML(s string) string {
	if s == "" {
		return s
	}
	// 先把块级闭合标签转成换行，便于 LLM 阅读分段。
	s = strings.ReplaceAll(s, "</p>", "\n")
	s = strings.ReplaceAll(s, "<br>", "\n")
	s = strings.ReplaceAll(s, "<br/>", "\n")
	s = htmlTagRe.ReplaceAllString(s, "")
	return strings.TrimSpace(s)
}
