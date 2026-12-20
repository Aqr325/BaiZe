// Package arena 是白泽对接 iChunQiu（春秋云镜）RHG/春秋杯 AI 安全大赛开放平台
// 的接入层。它实现平台 openapi 的全部接口（取题 / 下发 / 状态 / 提交 flag /
// 关闭 / 重置 / 列表）与 AK/SK HMAC-SHA256 签名鉴权，以及 400/409/422/429/5xx
// 错误分类与「先查后建 / 幂等 / 退避」处理语义。
//
// 该包是纯平台通信层，不依赖白泽内部结构；白泽任务驱动见 cmd/arena。
package arena

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// DefaultBaseURL 是平台 openapi 基准地址。托管模式下若注入自定义变量
// PLATFORM_HOST 可覆盖（见接入指引 §二：追加自定义变量覆盖）。
const DefaultBaseURL = "https://ai-admin.ichunqiu.com"

// Credentials 携带 openapi 鉴权三要素（本地模式从平台获取；托管模式读
// FIXED_ACCESS_KEY / FIXED_SECRET_KEY / FIXED_TASK_UUID 环境变量注入）。
type Credentials struct {
	AccessKey string
	SecretKey string
	TaskUUID  string
}

// Client 是平台 openapi 客户端。一个 Client 绑定一份凭证与一个任务。
type Client struct {
	Creds      Credentials
	BaseURL    string
	HTTPClient *http.Client
}

// NewClient 构造客户端。baseURL 为空时使用 DefaultBaseURL。
func NewClient(creds Credentials, baseURL string) *Client {
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	return &Client{
		Creds:   creds,
		BaseURL: strings.TrimRight(baseURL, "/"),
		HTTPClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

// Sign 计算 HMAC-SHA256 签名（接入指引 附录 A）：
//
//  1. 取除 signature 外全部参数；
//  2. 按键名字典序升序排序（ksort）；
//  3. 按 http_build_query（RFC3986：空格 → %20）生成查询串；
//  4. 待签名串 = path + "?" + 查询串；
//  5. signature = hex(hmac_sha256(待签名串, secret_key))。
//
// path 必须以 "/" 开头，例如 "/openapi/v1/questions"。params 不含 signature。
func Sign(secretKey, path string, params map[string]string) string {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, rfc3986(k)+"="+rfc3986(params[k]))
	}
	canonical := path + "?" + strings.Join(parts, "&")
	mac := hmac.New(sha256.New, []byte(secretKey))
	_, _ = mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil))
}

// rfc3986 按 RFC3986 编码查询参数值。Go 的 url.QueryEscape 已保留 `-_.~`
// 并对空格编码为 `+`；RFC3986 要求空格为 `%20`，故做一次替换。字面 `+`
// 已被 QueryEscape 编码为 %2B，不会被误替换。
func rfc3986(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

// IsQuota reports whether err is the recoverable node-quota business error
// （下发的节点数量超过限制）。调用方必须「先查后建」（§2.2），不得判定失败。
func IsQuota(err error) bool {
	var e *apiError
	if errors.As(err, &e) {
		return e.IsQuota()
	}
	return false
}

// IsAuth reports whether err is an unrecoverable auth/param error.
func IsAuth(err error) bool {
	var e *apiError
	if errors.As(err, &e) {
		return e.IsAuth()
	}
	return false
}

// IsRetryable reports whether err may recover with a bounded wait
// （409 操作处理中 / 429 限流 / 500 / 503 / 网络层错误）。
func IsRetryable(err error) bool {
	var e *apiError
	if errors.As(err, &e) {
		return e.IsRetryable()
	}
	return false
}

// apiError 是统一响应信封的解析结果。
type apiError struct {
	Code    int
	Message string
	// HTTPStatus 是底层 HTTP 状态行（仅当请求未能拿到信封时非 0）。
	HTTPStatus int
}

func (e *apiError) Error() string {
	if e.HTTPStatus != 0 {
		return fmt.Sprintf("http %d: %s", e.HTTPStatus, e.Message)
	}
	return fmt.Sprintf("code=%d: %s", e.Code, e.Message)
}

// IsAuth reports whether the failure is an unrecoverable auth/param error
// (签名验证失败、凭证缺失、任务未过审、任务已结束/周期截止等)。
func (e *apiError) IsAuth() bool {
	if e.HTTPStatus != 0 {
		return false
	}
	if e.Code != 400 {
		return false
	}
	m := e.Message
	for _, s := range []string{
		"接口不存在", "不能为空", "签名验证失败", "请求已过期",
		"用户不存在", "任务不存在", "任务未通过审核", "任务已完成",
		"任务场景周期已截止", "禁止操作",
	} {
		if strings.Contains(m, s) {
			return true
		}
	}
	return false
}

// IsQuota reports whether the failure is the recoverable node-quota business
// error — 接入指引 §2.2: 必须「先查后建」，不代表无资源/参数错误。
func (e *apiError) IsQuota() bool {
	return e.HTTPStatus == 0 && e.Code == 400 &&
		strings.Contains(e.Message, "下发的节点数量超过限制")
}

// IsRetryable reports whether the failure may recover with a bounded wait:
// 409（操作处理中）、429（限流）、500/503（服务端）。调用方应按退避重试。
func (e *apiError) IsRetryable() bool {
	if e.HTTPStatus != 0 {
		// 底层网络层错误（超时/连接重置）也算可重试。
		return e.HTTPStatus == 429 || e.HTTPStatus == 500 || e.HTTPStatus == 503
	}
	return e.Code == 409 || e.Code == 429 || e.Code == 500 || e.Code == 503
}

// envelope 是统一响应信封。
type envelope struct {
	Code    int             `json:"code"`
	Data    json.RawMessage `json:"data"`
	Message string          `json:"message"`
}

// call 执行一次带签名的平台请求。method 为 GET/POST；path 以 / 开头；
// params 为全部业务参数（不含 signature，本函数自动追加鉴权三要素）。
// 返回解析后的 data 原始字节。
func (c *Client) call(ctx context.Context, method, path string, params map[string]string) (json.RawMessage, error) {
	if c.Creds.AccessKey == "" || c.Creds.SecretKey == "" || c.Creds.TaskUUID == "" {
		return nil, &apiError{HTTPStatus: 400, Message: "凭证不完整：需 access_key/secret_key/task_uuid"}
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	full := make(map[string]string, len(params)+3)
	for k, v := range params {
		full[k] = v
	}
	full["access_key"] = c.Creds.AccessKey
	full["task_uuid"] = c.Creds.TaskUUID
	full["timestamp"] = ts
	sig := Sign(c.Creds.SecretKey, path, full)
	full["signature"] = sig

	// 参数全部放入 URL 查询串（指引允许：GET 用查询串；POST 亦允许查询串，
	// 签名基于"收到的全部参数"，查询串传递与签名计算一致）。
	query := make(url.Values, len(full))
	for k, v := range full {
		query.Set(k, v)
	}
	u := c.BaseURL + path + "?" + query.Encode()
	req, err := http.NewRequestWithContext(ctx, method, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, &apiError{HTTPStatus: 0, Message: err.Error()}
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, &apiError{HTTPStatus: resp.StatusCode, Message: err.Error()}
	}
	var env envelope
	if err := json.Unmarshal(body, &env); err != nil {
		// 非 JSON（网关反代 502/504 等）：透传 HTTP 状态。
		return nil, &apiError{HTTPStatus: resp.StatusCode, Message: strings.TrimSpace(string(body))}
	}
	if env.Code != 200 {
		return nil, &apiError{Code: env.Code, Message: env.Message}
	}
	return env.Data, nil
}
