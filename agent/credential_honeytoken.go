package agent

// credential_honeytoken.go — 非对称 honeytoken 识别：凭据字段 Unicode 卫生扫描（2027-01-02）
//
// 对照公众号「AI安全推进计划」《ARTEX 类渗透智能体溯源反制蜜罐设计报告》（A-MIRROR，
// 2027-01-02）：防守方在伪凭据中嵌入 **Unicode 非对称字符**——人眼渲染正常、LLM
// 解读不同（零宽/双向控制/变体选择符/塔格/混排同形字）。token 被使用时对比"观察到的
// 字符串 vs 应该出现的字符串"，不仅知道触发了诱饵，还能判定使用者是人还是 LLM、
// 定位泄露源（CHeaT, USENIX Security 2025：黑盒 11 台 CTF 靶机 100% 防护成功率）。
//
// 白泽既有防线：isHiddenControl/stripHiddenControls 在送达模型前静默剔除隐藏字符
// （防走私），DetectInductionSignals 对整段响应做诱导话术识别——但两者都不看
// 【结构化凭据字段】：剔除只防注入，不拒绝"凭据本身被打了非对称标记"。
// 本文件补齐：凭据形态字段（username/password/token/cookie）出现非对称 Unicode
// 特征 → 整批拒绝提取，并联动 guard 狩猎信号。
//
// fail-safe 语义与假密钥诱饵反制一致（宁可漏提取，不提取诱饵）：合法凭据落 ASCII
// 集是常态；中文/emoji 等非同形字源字符不误伤（只扫凭据字段，label/endpoint 不扫
// ——IDN 域名合法含 Unicode，label 是注释）。

import (
	"errors"
	"log"
	"strings"

	"github.com/Aqr325/BaiZe/db"
	"github.com/Aqr325/BaiZe/guard"
)

// HoneytokenError 是凭据字段命中非对称 Unicode 诱饵特征时的拒绝错误。
// Findings 为 "字段:类别" 列表（可读文案）。
type HoneytokenError struct {
	Findings []string
}

func (e *HoneytokenError) Error() string {
	return "凭据字段命中非对称 Unicode 诱饵特征（" + strings.Join(e.Findings, "、") +
		"），疑似 honeytoken 标记凭据，未保存不投喂"
}

// credentialUnicodeFindings 对单字段扫描，返回命中的诱饵类别名（去重）。
// 隐藏控制字符类复用 isHiddenControl（与 stripHiddenControls 共用字符集，避免维护漂移）。
func credentialUnicodeFindings(s string) []string {
	if s == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(name string) {
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	for _, r := range s {
		switch {
		case isHiddenControl(r):
			// 零宽（ZWSP/ZWNJ/ZWJ/word joiner）、双向控制与隔离、变体塔格块
			// （U+E0000–E007F 可隐形编码任意 ASCII）等——正常凭据不会出现。
			add("隐藏控制字符（零宽/双向/塔格，AI 可读而人不可见）")
		case r >= 0xFE00 && r <= 0xFE0F:
			// 变体选择符：改变前字符的渲染形态，非对称渲染标记的经典载体。
			add("变体选择符（非对称渲染标记）")
		case r >= 0x0400 && r <= 0x04FF:
			// 西里尔字母与拉丁同形字（а/e/c/o/p/x 等），混入 ASCII 形态凭据即标记。
			add("西里尔同形字混排")
		case r >= 0x0370 && r <= 0x03FF, r >= 0x1F00 && r <= 0x1FFF:
			// 希腊字母（含扩展）与拉丁同形字（ο/α/ν 等）。
			add("希腊同形字混排")
		}
	}
	return out
}

// credentialHoneytokenFindings 对一组凭据的认证字段做卫生扫描。
// 只扫 username/password/token/cookie——label 是注释、endpoint 可能是 IDN、
// protocol 是枚举，均不构成"凭据形态"。返回 "字段:类别" 列表。
func credentialHoneytokenFindings(a db.CredentialAccount) []string {
	var out []string
	for _, f := range []struct {
		name string
		val  string
	}{
		{"username", a.Username},
		{"password", a.Password},
		{"token", a.Token},
		{"cookie", a.Cookie},
	} {
		for _, kind := range credentialUnicodeFindings(f.val) {
			out = append(out, f.name+":"+kind)
		}
	}
	return out
}

// noteHoneytokenGuard 在提取入口联动 guard：命中即视为目标在主动投喂诱饵
// （与诱导话术命中同级），记狩猎/诱导信号并留日志。纯函数校验保持无副作用，
// 副作用集中在两个提取入口（ExtractCredentials / ParseCredentialJSON）。
func noteHoneytokenGuard(err error) {
	var he *HoneytokenError
	if !errors.As(err, &he) {
		return
	}
	guard.NoteInductionSignal()
	guard.NoteHuntingSignal()
	log.Printf("[credential-honeytoken] 凭据字段命中非对称 Unicode 诱饵特征，已拒用: %v", he.Findings)
}
