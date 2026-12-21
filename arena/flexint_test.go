package arena

import (
	"encoding/json"
	"testing"
)

// TestFlexIntUnmarshal 验证平台偶发把数字字段返回成字符串时不再整体反序列化失败。
// 2026-12-20 天阁星 docker_type:"1" 曾导致 DeployResult 解析崩溃 → 实例泄漏 →
// 堵死后续 13 题。此测试锁死修复行为。
func TestFlexIntUnmarshal(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want int
	}{
		{"数字", `{"docker_type":1}`, 1},
		{"数字字符串", `{"docker_type":"1"}`, 1},
		{"带空格字符串", `{"docker_type":" 2 "}`, 2},
		{"null", `{"docker_type":null}`, 0},
		{"空字符串", `{"docker_type":""}`, 0},
		{"非数字字符串归零", `{"docker_type":"abc"}`, 0},
		{"缺失", `{}`, 0},
		{"负数", `{"docker_type":-1}`, -1},
	}
	for _, c := range cases {
		var d DeployResult
		if err := json.Unmarshal([]byte(c.raw), &d); err != nil {
			t.Errorf("%s: 反序列化失败: %v", c.name, err)
			continue
		}
		if int(d.DockerType) != c.want {
			t.Errorf("%s: DockerType=%d, want %d", c.name, d.DockerType, c.want)
		}
	}
}

// TestFlexIntDeployFull 验证一整个真实形态的 deploy 响应（混合字符串/数字字段）能解析。
func TestFlexIntDeployFull(t *testing.T) {
	raw := `{"domain":"eci-xxx:80","docker_uuid":"eci-xxx","docker_type":"1",` +
		`"deploy_mode":"1","engine_id":"7","ip":"10.0.0.1","port":"8080"}`
	var d DeployResult
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		t.Fatalf("deploy 解析失败: %v", err)
	}
	if d.DockerUUID != "eci-xxx" || d.DockerType != 1 || d.Port != 8080 {
		t.Fatalf("解析结果不符: %+v", d)
	}
	if d.IsVirtual() {
		t.Fatalf("真实容器不应被判为虚拟题: %+v", d)
	}
	if d.AccessAddr() != "eci-xxx:80" {
		t.Fatalf("AccessAddr=%q", d.AccessAddr())
	}
}

// TestFlexIntContainerList 验证 containers 列表里字符串化的 flag 计数字段也能解析。
func TestFlexIntContainerList(t *testing.T) {
	raw := `{"data":[{"question_uuid":"q1","status":"2","docker_type":"1",` +
		`"flag_correct":"1","flag_total":"1","flag_pass":"1"}]}`
	var lp struct {
		Data []ContainerResult `json:"data"`
	}
	if err := json.Unmarshal([]byte(raw), &lp); err != nil {
		t.Fatalf("containers 解析失败: %v", err)
	}
	if len(lp.Data) != 1 {
		t.Fatalf("条目数=%d", len(lp.Data))
	}
	c := lp.Data[0]
	if c.Status != 2 || c.FlagCorrect != 1 || c.FlagPass != 1 {
		t.Fatalf("字段解析不符: %+v", c)
	}
}
