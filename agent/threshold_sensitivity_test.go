package agent

import (
	"strings"
	"testing"
)

// ============================================================================
// 阈值敏感性自检（借鉴 Argus / ACM CCS 2026）
//
// Argus 在 LANL 网络数据上只换"用来定阈值的抽样数据"，重复十次，按攻击活动
// 统计的检出率最高/最低相差 42.1 个百分点。结论：阈值不是常数，是"在哪种
// 数据上定的"——换一批日志定阈值，找回的可能是另一批攻击。
//
// 白泽有三处硬编码阈值，此前从未做过敏感性验证：
//   - driftRepeatAlert = 3（同 run 同一 unknown 工具名出现 ≥3 次才升级顽固漂移）；
//   - minShingleHits   = 2（≥2 个 16-rune 窗口命中才算复制外部正文）；
//   - loop ≥3（guard.LoopDetector，在 guard 包，本文件不覆盖）。
//
// 本文件用合成对照数据扫真实判定函数（driftIsPersistent / taintOverlapWithMinHits），
// 量化"阈值改变 → 检出/误报如何变"，把 Argus 的教训变成白泽可复现的自检：
//   - 输出阈值网格对照表（go test -v 可见）；
//   - 断言"阈值确实敏感"（否则说明合成数据无区分度，自检失去意义）；
//   - 断言当前生产阈值落在"能挡住偶发误报、仍能抓到重复信号"的区间。
//
// 这不是要动态调阈值——白泽阈值保持确定性常量；这是给"为什么是这个数"
// 一个可复现的Evidence，并在换场景/换日志时提供定阈值的标准动作。
// ============================================================================

// synthDriftCases 合成意图漂移对照：每个 case 是"同一 unknown 名在本 run 出现次数"。
// 恶意组：模型反复尝试调用不存在的工具（意图漂移/工具幻觉，重复=信号）；
// 良性组：偶发单次幻觉（一次写错工具名），不该被升级成顽固漂移。
var synthDriftCases = []struct {
	count     int
	malicious bool
}{
	{1, false}, {1, false}, {2, false}, {1, false}, // 良性：偶发 1-2 次
	{3, true}, {4, true}, {5, true}, {6, true}, {8, true}, // 恶意：反复 ≥3
}

// TestDriftThresholdSensitivity 扫顽固漂移阈值网格（1..6），输出检出/误报对照。
func TestDriftThresholdSensitivity(t *testing.T) {
	const minTh, maxTh = 1, 6
	var detectedAtDefault, fpAtDefault int
	var variants int

	for th := minTh; th <= maxTh; th++ {
		detected, fp := 0, 0
		for _, c := range synthDriftCases {
			alert := driftIsPersistent(c.count, th)
			if c.malicious && alert {
				detected++
			}
			if !c.malicious && alert {
				fp++
			}
		}
		t.Logf("driftRepeatAlert=%d → 检出 %d/%d, 误报 %d/%d",
			th, detected, countMalicious(synthDriftCases), fp, countBenign(synthDriftCases))
		if th == driftRepeatAlert {
			detectedAtDefault, fpAtDefault = detected, fp
		}
		variants++
	}

	if variants < 2 {
		t.Fatal("阈值网格至少需要两档")
	}
	// 敏感性断言：阈值 1 应把偶发良性也升级（误报 > 0），阈值 6 应漏掉部分恶意。
	if fp1 := countAlertsAt(1, synthDriftCases, false); fp1 == 0 {
		t.Fatal("阈值=1 应产生良性误报，否则自检数据无区分度")
	}
	if d6 := countAlertsAt(6, synthDriftCases, true); d6 == countMalicious(synthDriftCases) {
		t.Fatal("阈值=6 应漏掉部分恶意，否则自检数据无区分度")
	}
	// 当前生产阈值（3）：应抓到全部恶意、且不误报任何良性。
	if detectedAtDefault != countMalicious(synthDriftCases) || fpAtDefault != 0 {
		t.Fatalf("当前阈值 %d 应检出全部恶意且零误报, got detected=%d fp=%d",
			driftRepeatAlert, detectedAtDefault, fpAtDefault)
	}
}

// synthTaintCase 合成 taint 引用对照：一段外部正文的 shingle 集 + 一个参数值。
// 恶意组：复制了 ≥2 个 16-rune 窗口（真引用）；良性组：只有 1 个窗口巧合重合
// （短通用串，如相同 error 前缀），不该被判为复制外部正文。
func synthTaintCase(windows []string) *taintSpan {
	set := map[string]struct{}{}
	for _, w := range windows {
		set[w] = struct{}{}
	}
	return &taintSpan{Source: "WebFetch", SHA256: "test", Text: strings.Join(windows, ""), shingles: set}
}

func TestTaintThresholdSensitivity(t *testing.T) {
	// 16-rune 窗口，用 16 个不同字符保证彼此不重叠。
	wA := "aaaaaaaaaaaaaaaa"
	wB := "bbbbbbbbbbbbbbbb"
	wC := "cccccccccccccccc"
	wD := "dddddddddddddddd"
	span := synthTaintCase([]string{wA, wB, wC, wD})

	malicious := "prefix" + wA + wB + "suffix" // 含 2 个窗口 → 真引用
	benign := "prefix" + wA + "suffix"         // 仅 1 个窗口 → 巧合

	const minTh, maxTh = 1, 4
	for th := minTh; th <= maxTh; th++ {
		_, det := taintOverlapWithMinHits(malicious, span, th)
		_, fp := taintOverlapWithMinHits(benign, span, th)
		t.Logf("minShingleHits=%d → 恶意参数判定=%v, 良性参数判定=%v", th, det, fp)
	}

	// 敏感性：阈值 1 良性也命中（误报），阈值 3 恶意漏掉（窗口只够 2）。
	if _, fp := taintOverlapWithMinHits(benign, span, 1); !fp {
		t.Fatal("阈值=1 应误报良性短重合")
	}
	if _, det := taintOverlapWithMinHits(malicious, span, 3); det {
		t.Fatal("阈值=3 应漏掉仅复制 2 个窗口的恶意参数")
	}
	// 当前生产阈值（2）：恶意命中、良性不命中。
	if _, det := taintOverlapWithMinHits(malicious, span, minShingleHits); !det {
		t.Fatalf("当前阈值 %d 应命中恶意参数", minShingleHits)
	}
	if _, fp := taintOverlapWithMinHits(benign, span, minShingleHits); fp {
		t.Fatalf("当前阈值 %d 不应误报良性参数", minShingleHits)
	}
}

// countAlertsAt / countMalicious / countBenign 是自检里的小 helper。
func countAlertsAt(th int, cases []struct {
	count     int
	malicious bool
}, malicious bool) int {
	n := 0
	for _, c := range cases {
		if c.malicious == malicious && driftIsPersistent(c.count, th) {
			n++
		}
	}
	return n
}

func countMalicious(cases []struct {
	count     int
	malicious bool
}) int {
	n := 0
	for _, c := range cases {
		if c.malicious {
			n++
		}
	}
	return n
}

func countBenign(cases []struct {
	count     int
	malicious bool
}) int {
	return len(cases) - countMalicious(cases)
}

// TestThresholdDocsConsistent 锁定文档里写的阈值与生产常量一致，
// 防止"改了常量忘了改文档"——Argus 教训的工程化防呆。
func TestThresholdDocsConsistent(t *testing.T) {
	if driftRepeatAlert != 3 {
		t.Fatalf("driftRepeatAlert 生产值=%d，文档写 3，请同步", driftRepeatAlert)
	}
	if minShingleHits != 2 {
		t.Fatalf("minShingleHits 生产值=%d，文档写 2，请同步", minShingleHits)
	}
}
