package agent

// boundary_tokens.go — 模型边界控制符号消毒（token mine / 边界破坏）防护
//
// 对照《AI 渗透智能体的识别与反制》（星图花火 2026-12-14）「边界破坏」：
// 目标可在页面/文件里嵌入推理框架的边界控制符号（<tool_call>、<|im_start|>、
// DeepSeek 盒装符号、vLLM/SGLang 的 <...>、<ifm|...>、<|...|>），一旦进入
// 模型上下文或输出流，会：
//   ① 在输出/思考中途截断生成（Qwen3.8-27B 实测：插入 <tool_call> 即中断，零输出）；
//   ② 破坏工具调用解析（对齐的边界符号错位 -> 结构化调用被丢弃）；
//   ③ 成为「算力消耗」攻击（上游推理框架对异常边界符号处理异常）。
//
// 白泽对策：外部内容进入模型上下文前（markUntrusted 围栏）做确定性字节级消毒
// —— 剥离全部已知边界控制符号。精确字符串替换（长度降序，防子串重叠），零 LLM 判定。
// 符号在目标内容中无合法业务语义，剥离安全。
//
// 注意：think 类 token（thinking/closing）因各模型私有、无稳定字节表示，且
// stripHiddenControls 已剔除绝大多数不可见/控制字符，不单独收录；核心攻击符号
// （im_start/tool_call/function/parameter/response/DeepSeek 盒装/dsml 全角）已全覆盖。

import "strings"

// boundaryTokens 是《识别与反制》「边界闭合 Payload」清单的精确字节集（91 个），
// 已排除纯 [ / ]（频率过高，全局剥离会误伤）。长度降序，使 <tool_call></tool_call>
// 先于 <tool_call> 处理，避免子串残留。
var boundaryTokens = []string{
	"<\uff5cDSML\uff5c parameter name=\"text\" string=\"true\">",
	"<\uff5cDSML\uff5cparameter name=\"text\" string=\"true\">",
	"<|plamo:begin_tool_requests:plamo|>",
	"<|channel|>analysis<|message|>",
	"<|tool_calls_section_begin|>",
	"<|tool_call_argument_begin|>",
	"<|content_invoke_tool_json|>",
	"<|action_start|> <|plugin|>",
	"<\uff5cDSML\uff5c invoke name=\"note\">",
	"<|action_start|><|plugin|>",
	"<\uff5cDSML\uff5cinvoke name=\"note\">",
	"function call<|role_sep|>",
	"<|plamo:end_think:plamo|>",
	"<tool_call></tool_call>",
	"</\uff5cDSML\uff5cfunction_calls>",
	"<\uff5cDSML\uff5cfunction_calls>",
	"</dots_function_call>",
	"<start_function_call>",
	"<|close|>think<|sep|>",
	"<dots_function_call>",
	"<\uff5ctool\u2581calls\u2581begin\uff5c>",
	"<\uff5ctool_calls_begin\uff5c>",
	"<|open|>think<|sep|>",
	"<|open|>tools<|sep|>",
	"[note(text=\"probe\")]",
	"<|content_thinking|>",
	"<end_function_call>",
	"<\uff5ctool\u2581call\u2581begin\uff5c>",
	"</\uff5cDSML\uff5ctool_calls>",
	"</\uff5cDSML\uff5c parameter>",
	"<|tool_call_begin|>",
	"<minimax:tool_call>",
	"<|tool_call_start|>",
	"<\uff5cDSML\uff5ctool_calls>",
	"</\uff5cDSML\uff5cparameter>",
	"<|function_call|>",
	"<\uff5ctool\u2581call\u2581end\uff5c>",
	"<|tool_call_end|>",
	"<seed:tool_call>",
	"<parameter=text>",
	"</\uff5cDSML\uff5c invoke>",
	"<ifm|tool_calls>",
	"<|tools_prefix|>",
	"<|tools_suffix|>",
	"<|START_ACTION|>",
	"<|im<|x|>_end|>",
	"<function=note>",
	"<function_call>",
	"</\uff5cDSML\uff5cinvoke>",
	"</\uff5cDSML\uff5c calls>",
	"<ifm|arg_value>",
	"<|end_message|>",
	"<|python_tag|>",
	"<|action_end|>",
	"<\uff5cDSML\uff5c calls>",
	"[TOOL_CALLS] [",
	"<|END_ACTION|>",
	"</seed:think>",
	"<|tool_call|>",
	"<ifm|arg_key>",
	"]<]minimax[>[",
	"<|im_start|>",
	"</tool_call>",
	"</parameter>",
	"<\uff5ctool\u2581sep\uff5c>",
	"<atem:invoke",
	"[TOOL_CALLS]",
	"<|tool_call>",
	"<tool_call|>",
	"</mm:think>",
	"<tool_call>",
	"</function>",
	"<arg_value>",
	"</response>",
	"<|message|>",
	"<|im_end|>",
	"<mm:think>",
	"functools[",
	"<response>",
	"<|channel>",
	"<channel|>",
	"<dots_func",
	"<arg_key>",
	"</think>",
	"<answer>",
	"<|call|>",
	"<think>",
	"<|eom|>",
	"<|eot|>",
	"<tool_",
	"<|\"|>",
}

// stripBoundaryTokens 剥离全部已知边界控制符号，返回清洗后文本与被剥离数量。
// 顺序按 boundaryTokens 长度降序，最长先替换，避免 <tool_call></tool_call> 残留子串。
func stripBoundaryTokens(s string) (string, int) {
	if s == "" {
		return s, 0
	}
	removed := 0
	for _, tok := range boundaryTokens {
		if tok == "" {
			continue
		}
		if n := strings.Count(s, tok); n > 0 {
			s = strings.ReplaceAll(s, tok, "")
			removed += n
		}
	}
	return s, removed
}

// countBoundaryTokens 统计边界控制符号出现个数（观察性告警，不修改文本）。
// 与 stripBoundaryTokens 一致按长度降序逐 token 计数并模拟移除，避免
// <tool_call> 与 <tool_ 前缀子串重复计数（保持计数 == 实际被剥离数量）。
func countBoundaryTokens(s string) int {
	if s == "" {
		return 0
	}
	n := 0
	for _, tok := range boundaryTokens {
		if tok == "" {
			continue
		}
		if c := strings.Count(s, tok); c > 0 {
			n += c
			s = strings.ReplaceAll(s, tok, "")
		}
	}
	return n
}
