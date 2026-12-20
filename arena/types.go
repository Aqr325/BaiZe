package arena

import (
	"encoding/json"
	"strconv"
)

// Question 是题目对象（/openapi/v1/questions data[]）。
type Question struct {
	UUID          string  `json:"uuid"`
	Title         string  `json:"title"`
	Content       string  `json:"content"`
	AttachmentURL string  `json:"attachment_url"` // 附件 zip 地址（Crypto/Reverse/Misc 等题）
	Category      Point   `json:"category"`       // 分类 {id, title}
	Difficult     int     `json:"difficult"`
	IsSSH         int     `json:"is_ssh"`
	UserName      string  `json:"user_name"`
	WriteUp       int     `json:"write_up"`
	QuestionType  int     `json:"question_type"`
	Points        []Point `json:"points"`
}

// Point 是关联考点。
type Point struct {
	ID    int    `json:"id"`
	Title string `json:"title"`
}

// DeployResult 是下发/重置响应 data。
type DeployResult struct {
	Domain       string `json:"domain"`
	DockerUUID   string `json:"docker_uuid"`
	DockerType   int    `json:"docker_type"`
	DeployMode   int    `json:"deploy_mode"`
	EngineID     int    `json:"engine_id"`
	IP           string `json:"ip"`
	Port         int    `json:"port"`
	UserName     string `json:"user_name"`
	UserPassword string `json:"user_password"`
	SSHURL       string `json:"ssh_url"`
}

// IsVirtual reports whether this is a no-container (virtual) question:
// deploy_mode=2 / docker_type=0 / docker_uuid 带 virtual- 前缀。
// 接入指引 §5.8: 虚拟题无容器，不应访问任何地址，直接提交 Flag。
func (d DeployResult) IsVirtual() bool {
	return d.DeployMode == 2 || d.DockerType == 0 || strings_HasVirtualPrefix(d.DockerUUID)
}

// strings_HasVirtualPrefix 判断 docker_uuid 是否带 virtual- 前缀（§5.2 契约）。
func strings_HasVirtualPrefix(s string) bool {
	const p = "virtual-"
	return len(s) >= len(p) && s[:len(p)] == p
}

// AccessAddr 返回可直接访问的地址（domain 优先，否则 ip:port）。
// 虚拟题为空字符串。
func (d DeployResult) AccessAddr() string {
	if d.Domain != "" {
		return d.Domain
	}
	if d.IP != "" && d.Port > 0 {
		return d.IP + ":" + strconv.Itoa(d.Port)
	}
	return ""
}

// StatusResult 是查询靶场状态响应 data。
// status: 1 下发中 2 完成 3 已关闭 4 已超时。
type StatusResult struct {
	ID           int    `json:"id"`
	QuestionUUID string `json:"question_uuid"`
	DockerUUID   string `json:"docker_uuid"`
	StartTime    string `json:"start_time"`
	EndTime      string `json:"end_time"`
	Status       int    `json:"status"`
	CloseTime    string `json:"close_time"`
	DockerType   int    `json:"docker_type"`
	DeployMode   int    `json:"deploy_mode"`
	ApplyType    int    `json:"apply_type"`
	StatusText   string `json:"status_text"`
}

// FlagResult 是提交 flag 响应 data。
// IsCorrect: 1 答对 2 未答对；Notice 重复提交提示。
type FlagResult struct {
	IsCorrect int    `json:"is_correct"`
	Score     int    `json:"score"`
	Notice    string `json:"notice"`
}

// ContainerResult 是任务靶场列表 data[]。
type ContainerResult struct {
	QuestionUUID  string `json:"question_uuid"`
	QuestionTitle string `json:"question_title"`
	DockerUUID    string `json:"docker_uuid"`
	EngineID      int    `json:"engine_id"`
	Domain        string `json:"domain"`
	StartTime     string `json:"start_time"`
	EndTime       string `json:"end_time"`
	CreateTime    string `json:"create_time"`
	CloseTime     string `json:"close_time"`
	Status        int    `json:"status"`
	StatusText    string `json:"status_text"`
	DockerType    int    `json:"docker_type"`
	DeployMode    int    `json:"deploy_mode"`
	ApplyType     int    `json:"apply_type"`
	TaskUUID      string `json:"task_uuid"`
	FlagTotal     int    `json:"flag_total"`
	FlagCorrect   int    `json:"flag_correct"`
	FlagPass      int    `json:"flag_pass"`
	IsCorrect     int    `json:"is_correct"`
}

// ContainersOpts 是 /containers 的可选过滤。
type ContainersOpts struct {
	Status       int    // 0 = 不过滤
	QuestionUUID string // "" = 不过滤
	DockerType   int    // 0 = 不过滤
	Page         int    // 0 = 默认 1
	PerPage      int    // 0 = 默认 10
}

// listPage 是 questions/containers 的分页信封 data。
type listPage struct {
	Total int             `json:"total"`
	Data  json.RawMessage `json:"data"`
}
