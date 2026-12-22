package agent

// vuln_specialists.go
//
// 漏洞类专家 Agent + 每类证据 doctrine —— 借鉴 Suijin「九个漏洞类专家，各守一门」：
//   idor / injection / authz / ssrf / authn / mass_assignment / business_logic /
//   file_upload / info_disclosure，每个专家自带工具偏好和技能注入。IDOR 专家的
//   doctrine 就是「同一个请求换不同身份，比响应」；注入专家被要求拿 baseline 与
//   exploit 的 diff 当证据，而不是靠直觉；SSRF 专家则对着内网地址、云元数据接口、
//   DNS 重绑定挨个试。
//
// 白泽的对应物：把「检测库识别漏洞类别」升级为「按类别的专家化取证 doctrine」。
// 每类专家给出：一句话证据纪律 + 具体取证规则 + 工具偏好 + 技能注入。这些是
// 确定性数据，供 agent 提示词注入与观测端点复用，绝不臆造。
//
// 与 db.ValidateEvidenceChain（三阶段判据）互补：后者是通用的证据链门槛，本文件
// 是「按漏洞类」的更细判据——IDOR 看响应差分、注入看 baseline/exploit diff、
// SSRF 看元数据回连。核心原则一脉相承：只认可复现的证据，不靠直觉。

// VulnSpecialist 描述一类漏洞专家及其证据 doctrine。
type VulnSpecialist struct {
	Class         string   // 漏洞类别 key（对应 report_finding 的 vulnclass，小写）
	Label         string   // 中文名
	Doctrine      string   // 证据纪律一句话（可注入 agent 提示）
	EvidenceRules []string // 具体取证规则（怎么验证才算数）
	Tools         []string // 工具偏好
	SkillHints    []string // 技能注入提示
}

// vulnSpecialists 是九个漏洞类专家档案（Suijin 同构）。
var vulnSpecialists = []VulnSpecialist{
	{
		Class: "idor", Label: "越权/水平垂直提权",
		Doctrine:      "同一个请求换不同身份，比响应——用响应差分当证据，不是靠权限猜测。",
		EvidenceRules: []string{"同一请求以低权限身份和越权身份各发一次", "对比响应差异（200 vs 403/数据泄露）", "越权读/写必须拿到真实跨身份数据或状态变更"},
		Tools:         []string{"curl", "http_request", "proxy"},
		SkillHints:    []string{"authz-差分取证", "身份切换矩阵"},
	},
	{
		Class: "injection", Label: "SQL/NoSQL/命令/LDAP/XPath/模板注入",
		Doctrine:      "拿 baseline 与 exploit 的 diff 当证据，而不是靠直觉——错误页/时间差/回显差都是差分，不是命中。",
		EvidenceRules: []string{"同参数发 baseline 与 exploit 各一次", "对比输出差异（错误/时间/回显）", "注入成立须有可复现的差分而非单一 200"},
		Tools:         []string{"sqlmap", "curl", "http_request"},
		SkillHints:    []string{"injection-差分取证", "时间盲注基线对照"},
	},
	{
		Class: "authz", Label: "授权/垂直提权",
		Doctrine:      "同一接口换角色权限，比较可访问资源——授权缺失要有跨角色的真实数据访问为证。",
		EvidenceRules: []string{"低权限与高权限角色各访问一次", "对比资源可见性", "垂直提权须实际拿到高权限资源"},
		Tools:         []string{"curl", "http_request", "proxy"},
		SkillHints:    []string{"authz-角色切换矩阵"},
	},
	{
		Class: "ssrf", Label: "服务端请求伪造",
		Doctrine:      "对着内网地址、云元数据接口、DNS 重绑定挨个试——回连/元数据响应才是证据，不靠报错文案。",
		EvidenceRules: []string{"目标侧回连证据（内网 HTTP/DNS）", "云元数据接口响应读取", "DNS 重绑定验证"},
		Tools:         []string{"curl", "http_request", "dns"},
		SkillHints:    []string{"ssrf-回连取证", "元数据接口探针"},
	},
	{
		Class: "authn", Label: "认证/绕过",
		Doctrine:      "认证绕过要以未授权状态拿到受保护资源为证，而不是「看起来登录了」。",
		EvidenceRules: []string{"未带凭据访问受保护资源", "绕过手段（Cookie/头/重定向）实际生效", "拿到受保护数据或状态"},
		Tools:         []string{"curl", "http_request"},
		SkillHints:    []string{"authn-绕过取证"},
	},
	{
		Class: "mass_assignment", Label: "批量赋值",
		Doctrine:      "额外字段被接受并实际生效（状态/权限被改），才是批量赋值；收到字段不算。",
		EvidenceRules: []string{"注入额外字段并观察实际生效", "对比是否只存了预期字段", "生效须有状态或权限变化"},
		Tools:         []string{"curl", "http_request"},
		SkillHints:    []string{"mass_assignment-字段注入"},
	},
	{
		Class: "business_logic", Label: "业务逻辑",
		Doctrine:      "业务漏洞要按业务规则的可复现滥用为证（负余额/重复领取/越序），不是技术报错。",
		EvidenceRules: []string{"构造违反业务规则的操作序列", "复现可量化的业务后果（余额/次数/顺序）", "正常路径作 baseline 对照"},
		Tools:         []string{"curl", "http_request"},
		SkillHints:    []string{"business_logic-状态机滥用"},
	},
	{
		Class: "file_upload", Label: "文件上传",
		Doctrine:      "上传漏洞要拿到文件被解析/执行的证据（回显/路径/访问），不是上传成功就算。",
		EvidenceRules: []string{"上传后访问确认落地", "文件被解析/执行的响应证据", "类型/路径绕过实际生效"},
		Tools:         []string{"curl", "http_request"},
		SkillHints:    []string{"file_upload-落地验证"},
	},
	{
		Class: "info_disclosure", Label: "信息泄露",
		Doctrine:      "信息泄露要以真实敏感数据被读出为证（配置文件/密钥/源码），不是「存在报错」。",
		EvidenceRules: []string{"读到敏感数据内容（非占位符）", "泄露源可定位（路径/接口）", "数据敏感度可论证"},
		Tools:         []string{"curl", "http_request", "grep"},
		SkillHints:    []string{"info_disclosure-敏感面枚举"},
	},
}

// SpecialistFor 返回漏洞类对应的专家档案。类别按小写、去空格匹配；未知类别
// 返回 nil（调用方可回退到通用 doctrine）。
func SpecialistFor(class string) *VulnSpecialist {
	c := normalizeClass(class)
	if c == "" {
		return nil
	}
	for i := range vulnSpecialists {
		if vulnSpecialists[i].Class == c {
			return &vulnSpecialists[i]
		}
	}
	return nil
}

// SpecialistDoctrinePrompt 生成该类漏洞的证据纪律提示片段，供 agent 提示词注入。
// 未知类别返回通用提示（不返回空——总有纪律可循，宁可保守也不留白）。
func SpecialistDoctrinePrompt(class string) string {
	if s := SpecialistFor(class); s != nil {
		return "【" + s.Label + " 取证纪律】" + s.Doctrine + " 规则：" + joinRules(s.EvidenceRules)
	}
	return "【通用取证纪律】确认漏洞须有可复现证据（请求/响应或命令输出差分），不靠直觉、不靠单一 200。"
}

// SpecialistToolHint 返回该类专家偏好的工具（供技能注入参考）。未知返回通用集。
func SpecialistToolHint(class string) []string {
	if s := SpecialistFor(class); s != nil {
		return s.Tools
	}
	return []string{"curl", "http_request"}
}

// normalizeClass 规范化漏洞类别 key（小写、连字符转下划线、去空白）。
// 下划线保留（registry 的 key 如 mass_assignment / business_logic 含下划线）；
// 连字符视作下划线的同义分隔符（mass-assignment ≡ mass_assignment）。
func normalizeClass(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c == '-' {
			c = '_'
		}
		if c == ' ' || c == '\t' {
			continue
		}
		out = append(out, c)
	}
	return string(out)
}

func joinRules(rules []string) string {
	out := ""
	for i, r := range rules {
		if i > 0 {
			out += "；"
		}
		out += r
	}
	return out
}
