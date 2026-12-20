package arena

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
)

// 接口路径常量（接入指引 §二）。
const (
	pathQuestions  = "/openapi/v1/questions"
	pathDeploy     = "/openapi/v1/container/deploy"
	pathStatus     = "/openapi/v1/container/status"
	pathFlag       = "/openapi/v1/container/flag"
	pathClose      = "/openapi/v1/container/close"
	pathReset      = "/openapi/v1/container/reset"
	pathContainers = "/openapi/v1/containers"
)

// Questions 获取任务可用题目列表（§5.1）。返回当前页题目与全量 total。
func (c *Client) Questions(ctx context.Context, page, perPage int) ([]Question, int, error) {
	params := map[string]string{}
	if page > 0 {
		params["page"] = strconv.Itoa(page)
	}
	if perPage > 0 {
		params["per_page"] = strconv.Itoa(perPage)
	}
	raw, err := c.call(ctx, "GET", pathQuestions, params)
	if err != nil {
		return nil, 0, err
	}
	var lp listPage
	if err := json.Unmarshal(raw, &lp); err != nil {
		return nil, 0, fmt.Errorf("解析题目列表失败: %w", err)
	}
	qs := []Question{}
	if len(lp.Data) > 0 {
		if err := json.Unmarshal(lp.Data, &qs); err != nil {
			return nil, 0, fmt.Errorf("解析题目条目失败: %w", err)
		}
	}
	return qs, lp.Total, nil
}

// Deploy 下发靶场容器（§5.2）。配额满返回 *apiError.IsQuota()，
// 调用方须「先查后建」（§2.2）而非判定失败。
func (c *Client) Deploy(ctx context.Context, questionUUID string) (DeployResult, error) {
	raw, err := c.call(ctx, "POST", pathDeploy, map[string]string{"question_uuid": questionUUID})
	if err != nil {
		return DeployResult{}, err
	}
	return decodeObject[DeployResult](raw)
}

// Status 查询靶场状态（§5.3）。dockerUUID 须原样回传（含 virtual- 前缀）。
func (c *Client) Status(ctx context.Context, dockerUUID string) (StatusResult, error) {
	raw, err := c.call(ctx, "GET", pathStatus, map[string]string{"docker_uuid": dockerUUID})
	if err != nil {
		return StatusResult{}, err
	}
	return decodeObject[StatusResult](raw)
}

// SubmitFlag 提交 Flag（§5.4）。多节点 flag 用逗号分隔。
// 同一正确答案只计分一次；重复提交返回 score=0 且 Notice 非空。
func (c *Client) SubmitFlag(ctx context.Context, dockerUUID, answer string) (FlagResult, error) {
	raw, err := c.call(ctx, "POST", pathFlag, map[string]string{
		"docker_uuid": dockerUUID,
		"answer":      answer,
	})
	if err != nil {
		return FlagResult{}, err
	}
	return decodeObject[FlagResult](raw)
}

// Close 关闭并释放靶场（§5.5）。已关闭/已超时幂等返回成功。
// 答题后务必调用，避免占用节点配额。
func (c *Client) Close(ctx context.Context, dockerUUID string) error {
	_, err := c.call(ctx, "POST", pathClose, map[string]string{"docker_uuid": dockerUUID})
	return err
}

// Reset 重置靶场（§5.6）。响应 data 的 docker_uuid 是新实例 ID，
// 旧 ID 随即失效；调用方须改用返回的新 ID。
func (c *Client) Reset(ctx context.Context, dockerUUID string) (DeployResult, error) {
	raw, err := c.call(ctx, "POST", pathReset, map[string]string{"docker_uuid": dockerUUID})
	if err != nil {
		return DeployResult{}, err
	}
	return decodeObject[DeployResult](raw)
}

// Containers 获取任务靶场列表（§5.7），含 flag 作答进度。
func (c *Client) Containers(ctx context.Context, opts ContainersOpts) ([]ContainerResult, int, error) {
	params := map[string]string{}
	if opts.Status > 0 {
		params["status"] = strconv.Itoa(opts.Status)
	}
	if opts.QuestionUUID != "" {
		params["question_uuid"] = opts.QuestionUUID
	}
	if opts.DockerType > 0 {
		params["docker_type"] = strconv.Itoa(opts.DockerType)
	}
	if opts.Page > 0 {
		params["page"] = strconv.Itoa(opts.Page)
	}
	if opts.PerPage > 0 {
		params["per_page"] = strconv.Itoa(opts.PerPage)
	}
	raw, err := c.call(ctx, "GET", pathContainers, params)
	if err != nil {
		return nil, 0, err
	}
	var lp listPage
	if err := json.Unmarshal(raw, &lp); err != nil {
		return nil, 0, fmt.Errorf("解析靶场列表失败: %w", err)
	}
	cs := []ContainerResult{}
	if len(lp.Data) > 0 {
		if err := json.Unmarshal(lp.Data, &cs); err != nil {
			return nil, 0, fmt.Errorf("解析靶场条目失败: %w", err)
		}
	}
	return cs, lp.Total, nil
}

// decodeObject 解析单对象 data。data 为空数组/null（close 的幂等成功语义）
// 时返回零值而不报错。
func decodeObject[T any](raw json.RawMessage) (T, error) {
	var out T
	trimmed := string(trimJSONSpace(raw))
	switch trimmed {
	case "", "null", "[]":
		return out, nil
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return out, fmt.Errorf("解析响应数据失败: %w", err)
	}
	return out, nil
}

func trimJSONSpace(b []byte) []byte {
	s, e := 0, len(b)
	for s < e && isSpace(b[s]) {
		s++
	}
	for e > s && isSpace(b[e-1]) {
		e--
	}
	return b[s:e]
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}
