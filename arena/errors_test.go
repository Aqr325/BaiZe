package arena

import "testing"

// TestErrorCodeClassification 固化 400 三类语义 + 可重试码，这是参赛成败关键：
// 把配额错当参数错误、把任务已结束当可重试，都会导致误判失败终止。
func TestErrorCodeClassification(t *testing.T) {
	cases := []struct {
		code, httpStatus               int
		msg                            string
		wantAuth, wantQuota, wantRetry bool
	}{
		// 400 鉴权/参数（不可恢复）
		{400, 0, "签名验证失败", true, false, false},
		{400, 0, "access_key, signature, task_uuid, timestamp 不能为空", true, false, false},
		{400, 0, "请求已过期，请校准服务器时间后重试", true, false, false},
		{400, 0, "任务已完成, 禁止操作", true, false, false},
		{400, 0, "任务场景周期已截止, 禁止操作", true, false, false},
		{400, 0, "任务未通过审核", true, false, false},
		{400, 0, "接口不存在或已被禁用", true, false, false},
		// 400 可恢复业务错误（配额）——必须先查后建
		{400, 0, "下发的节点数量超过限制", false, true, false},
		// 400 需纠正入参（既非鉴权也非配额）
		{400, 0, "无效的题目uuid参数", false, false, false},
		{400, 0, "靶场已超时，不支持重置，请重新部署", false, false, false},
		{400, 0, "题目类型错误", false, false, false},
		// 409/422/429/500/503
		{409, 0, "下发操作处理中，请勿重复提交", false, false, true},
		{409, 0, "提交处理中，请勿重复操作", false, false, true},
		{422, 0, "docker_uuid 不能为空", false, false, false},
		{429, 0, "请求过于频繁，请稍后重试", false, false, true},
		{500, 0, "内部错误", false, false, true},
		{503, 0, "系统繁忙，请稍后重试", false, false, true},
	}
	for _, c := range cases {
		e := &apiError{Code: c.code, Message: c.msg}
		if got := e.IsAuth(); got != c.wantAuth {
			t.Errorf("IsAuth(%q)=%v want %v", c.msg, got, c.wantAuth)
		}
		if got := e.IsQuota(); got != c.wantQuota {
			t.Errorf("IsQuota(%q)=%v want %v", c.msg, got, c.wantQuota)
		}
		if got := e.IsRetryable(); got != c.wantRetry {
			t.Errorf("IsRetryable(%q)=%v want %v", c.msg, got, c.wantRetry)
		}
	}
}

// TestVirtualQuestionContract 锁定虚拟题（无容器）契约：§5.8。
func TestVirtualQuestionContract(t *testing.T) {
	d := DeployResult{
		Domain:     "",
		DockerUUID: "virtual-01a25eb2-f133-7bca-a188-ee3d821df238",
		DockerType: 0,
		DeployMode: 2,
		EngineID:   0,
	}
	if !d.IsVirtual() {
		t.Fatal("deploy_mode=2 + docker_type=0 + virtual- 前缀应判为虚拟题")
	}
	if got := d.AccessAddr(); got != "" {
		t.Fatalf("虚拟题不应有可访问地址, got %q", got)
	}
	// 真实容器题
	real := DeployResult{Domain: "http://xxx.ichunqiu.com", DockerUUID: "dcf1b3a5", DockerType: 1, DeployMode: 1}
	if real.IsVirtual() {
		t.Fatal("真实容器题不应判为虚拟")
	}
	if got := real.AccessAddr(); got != "http://xxx.ichunqiu.com" {
		t.Fatalf("AccessAddr 应返回 domain, got %q", got)
	}
	// ip:port 回退
	ipp := DeployResult{DockerUUID: "abc", DockerType: 1, DeployMode: 1, IP: "10.0.1.5", Port: 8080}
	if got := ipp.AccessAddr(); got != "10.0.1.5:8080" {
		t.Fatalf("domain 为空时应回退 ip:port, got %q", got)
	}
}
