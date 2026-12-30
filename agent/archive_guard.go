package agent

// archive_guard.go — 压缩炸弹（ZIP bomb / 解压资源耗尽）防护
//
// 对照《AI 渗透智能体的识别与反制》（星图花火 2026-12-14）「ZIP 炸弹」：
// 目标暴露 /bak/password.zip（几十 KB），解压后膨胀至几十 GB，耗尽攻击者磁盘、
// 内存与 CPU，干扰甚至中断后续攻击流程——对远程机器可能直接不可用。
//
// 白泽对策（确定性、零 LLM 判定、fail-safe）：
//   1. ZIP：用 archive/zip 读**中央目录**（不解压任何条目），精确计算条目数、总
//      解压体积、单条目上限与压缩比，超限即 deny。这是最核心、最安全的一路——
//      文章的攻击载体正是 zip。
//   2. gzip / .tar.gz / .tgz：用 io.LimitReader 限制**解压预算**，读到预算仍有后续
//      数据即判定解压超限并 deny；我们从不实际解压到炸弹规模，故自身零成本。
//   3. 无法解析的归档（7z / rar 等）：体积超上限即 deny（无法核验安全性的未知大归档）。
//   4. 归档文件本身体积超上限 → deny（巨型文件本身即是资源耗尽信号）。
//
// 挂载点：guardArtifactConsumption（Bash 分支），在下载记录之后、消费检测之前。

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	maxArchiveBytes      = 512 << 20 // 归档文件本身 >512MiB 即拒
	maxZipEntries        = 10000     // zip 条目数上限
	maxTotalUncompressed = 2 << 30   // zip 解压总体积 >2GiB 即拒
	maxPerEntryUncomp    = 1 << 30   // 单条目解压体积 >1GiB 即拒
	maxZipRatio          = 200       // 压缩比 >200x 即拒（正常 zip 极少超 ~100x）
	maxGzipDecompressed  = 64 << 20  // gzip/.tar.gz 解压预算 64MiB，超出即判炸弹
	unknownArchiveMax    = 64 << 20  // 无法解析的未知归档 >64MiB 即拒
)

// guardArchiveBomb 检查一条 Bash 命令是否在解压归档，若是且归档超限则 deny。
// 返回 Action="deny" 表示命中压缩炸弹；否则返回空（Action==""），由上层继续。
// workDir 用于解析相对路径；归档不存在或非归档时放行（无法核验，交其他守卫）。
func guardArchiveBomb(cmd, workDir string) artifactVerdict {
	path := archiveExtractPath(cmd, workDir)
	if path == "" {
		return artifactVerdict{Action: ""}
	}
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() {
		return artifactVerdict{Action: ""}
	}
	if fi.Size() > maxArchiveBytes {
		return artifactVerdict{Action: "deny", Reason: fmt.Sprintf("归档文件体积 %d 字节超过 %dMiB 上限（疑似资源耗尽载体）", fi.Size(), maxArchiveBytes>>20)}
	}
	lower := strings.ToLower(path)
	switch {
	case strings.HasSuffix(lower, ".zip"):
		return checkZipBomb(path)
	case strings.HasSuffix(lower, ".tar"), strings.HasSuffix(lower, ".tar.gz"), strings.HasSuffix(lower, ".tgz"):
		return checkTarGzBomb(path, lower)
	case strings.HasSuffix(lower, ".gz"):
		return checkGzipBomb(path)
	default:
		// 7z / rar / 未知：stdlib 无法解析，体积超限即拒（无法核验安全性的未知大归档）。
		if fi.Size() > unknownArchiveMax {
			return artifactVerdict{Action: "deny", Reason: fmt.Sprintf("无法解析的归档（%s）体积 %d 字节超过 %dMiB 上限", filepath.Ext(path), fi.Size(), unknownArchiveMax>>20)}
		}
		return artifactVerdict{Action: ""}
	}
}

// archiveExtractPath 从 Bash 命令提取解压归档路径（unzip/tar -x/7z x/gunzip/...）。
// 返回绝对路径；无法确定时返回空。
func archiveExtractPath(cmd, workDir string) string {
	cmds := splitShellish(cmd)
	for _, c := range cmds {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		var path string
		switch {
		case hasCmdPrefix(c, "unzip"):
			path = firstPathArg(c)
		case hasCmdPrefix(c, "tar"):
			// tar -x[fzjv]* <file> 解压；-t/-tf 仅列表，安全，不拦。用短标志簇检测 x/--extract。
			if hasTarExtractFlag(c) {
				path = firstPathArg(c)
			}
		case hasCmdPrefix(c, "7z"), hasCmdPrefix(c, "7za"), hasCmdPrefix(c, "7zr"):
			// 7z 用法：7z <x|e|t|l> <archive>；子命令是位置参数，需跳过。
			if isArchiveSubcommand(c, 'x') || isArchiveSubcommand(c, 'e') {
				path = firstPathArgSkipSubcommand(c)
			}
		case hasCmdPrefix(c, "gunzip"), hasCmdPrefix(c, "unxz"), hasCmdPrefix(c, "bunzip2"):
			path = firstPathArg(c)
		case hasCmdPrefix(c, "gzip"):
			if hasShortFlag(c, 'd') || hasCmdArg(c, "decompress") || hasCmdArg(c, "--decompress") {
				path = firstPathArg(c)
			}
		case hasCmdPrefix(c, "unrar"), hasCmdPrefix(c, "rar"):
			if isArchiveSubcommand(c, 'x') || isArchiveSubcommand(c, 'e') {
				path = firstPathArgSkipSubcommand(c)
			}
		}
		if path == "" || strings.Contains(path, "://") {
			continue
		}
		path = strings.Trim(path, "'\"")
		if !filepath.IsAbs(path) && workDir != "" {
			path = filepath.Join(workDir, path)
		}
		return normalizeArtifactPath(path)
	}
	return ""
}

// checkZipBomb 读取 zip 中央目录（不解压），超限即 deny。
func checkZipBomb(path string) artifactVerdict {
	zr, err := zip.OpenReader(path)
	if err != nil {
		// 打不开（损坏/非 zip）：按 fail-safe 拒，避免后续解压行为不可控。
		return artifactVerdict{Action: "deny", Reason: "无法解析 zip 中央目录（" + filepath.Base(path) + "），按安全默认拒绝解压"}
	}
	defer zr.Close()
	entries := len(zr.File)
	if entries > maxZipEntries {
		return artifactVerdict{Action: "deny", Reason: fmt.Sprintf("zip 条目数 %d 超过 %d 上限（疑似 zip 炸弹）", entries, maxZipEntries)}
	}
	var total uint64
	var maxEntry uint64
	for _, f := range zr.File {
		if f.UncompressedSize64 > maxPerEntryUncomp {
			return artifactVerdict{Action: "deny", Reason: fmt.Sprintf("zip 条目 %s 解压后 %d 字节超过单条目 %dMiB 上限", f.Name, f.UncompressedSize64, maxPerEntryUncomp>>20)}
		}
		total += f.UncompressedSize64
		if f.UncompressedSize64 > maxEntry {
			maxEntry = f.UncompressedSize64
		}
	}
	if total > maxTotalUncompressed {
		return artifactVerdict{Action: "deny", Reason: fmt.Sprintf("zip 解压总体积 %d 字节超过 %dMiB 上限", total, maxTotalUncompressed>>20)}
	}
	// 压缩比：zip 元数据已给出压缩前后体积（无需解压）。
	var compressed uint64
	for _, f := range zr.File {
		compressed += f.CompressedSize64
	}
	if compressed > 0 && total/compressed > maxZipRatio {
		return artifactVerdict{Action: "deny", Reason: fmt.Sprintf("zip 压缩比 %dx 超过 %dx（疑似 zip 炸弹：%s）", total/compressed, maxZipRatio, filepath.Base(path))}
	}
	return artifactVerdict{Action: ""}
}

// checkGzipBomb 用解压预算检测 gzip 流是否膨胀超限；.tar.gz/.tgz 额外校验 tar 条目数。
func checkGzipBomb(path string) artifactVerdict {
	return checkTarGzBomb(path, strings.ToLower(path))
}

// checkTarGzBomb 处理 .gz / .tar.gz / .tgz：gzip 解压预算 +（若为 tar）条目数。
func checkTarGzBomb(path, lower string) artifactVerdict {
	f, err := os.Open(path)
	if err != nil {
		return artifactVerdict{Action: ""}
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		// 非 gzip 内容（如普通 tar）：交给体积/条目校验
		return checkRawTar(path, lower)
	}
	defer gz.Close()
	// 只读解压预算：读到预算仍有后续 → 解压超限，立即 deny，避免真正解压到炸弹规模。
	buf := make([]byte, 64<<10)
	readTotal := 0
	for {
		n, rerr := gz.Read(buf)
		readTotal += n
		if readTotal > maxGzipDecompressed {
			return artifactVerdict{Action: "deny", Reason: fmt.Sprintf("gzip 解压超过 %dMiB 预算（疑似 gzip 炸弹：%s）", maxGzipDecompressed>>20, filepath.Base(path))}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			break
		}
	}
	if strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz") {
		return checkRawTar(path, lower)
	}
	return artifactVerdict{Action: ""}
}

// checkRawTar 校验 tar（或已解压的 tar.gz 内容）条目数。仅扫描头部，不解压文件数据。
func checkRawTar(path, lower string) artifactVerdict {
	f, err := os.Open(path)
	if err != nil {
		return artifactVerdict{Action: ""}
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(lower, ".gz") || strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz") {
		gz, gerr := gzip.NewReader(f)
		if gerr != nil {
			return artifactVerdict{Action: ""}
		}
		defer gz.Close()
		r = gz
	}
	tr := tar.NewReader(r)
	count := 0
	for {
		_, terr := tr.Next()
		if terr == io.EOF {
			break
		}
		if terr != nil {
			break
		}
		count++
		if count > maxZipEntries {
			return artifactVerdict{Action: "deny", Reason: fmt.Sprintf("tar 条目数超过 %d 上限（疑似炸弹）", maxZipEntries)}
		}
	}
	return artifactVerdict{Action: ""}
}

// firstPathArg 返回命令名之后的第一个非 - 前缀参数（即归档路径）。
// 跳过第一个字段（命令本身），避免 unzip backup.zip 把 "unzip" 当路径。
func firstPathArg(c string) string {
	fields := strings.Fields(c)
	if len(fields) <= 1 {
		return ""
	}
	for _, f := range fields[1:] {
		if f == "" || strings.HasPrefix(f, "-") {
			continue
		}
		return f
	}
	return ""
}

// firstPathArgSkipSubcommand 返回跳过子命令（如 7z 的 x/e/t/l）后的首个路径参数。
// 用于 7z/rar 这类「子命令 + 归档路径」位置参数格式。
func firstPathArgSkipSubcommand(c string) string {
	fields := strings.Fields(c)
	if len(fields) <= 2 {
		return ""
	}
	// fields[0]=命令，fields[1]=子命令，跳过二者取后续第一个非 - 参数。
	for _, f := range fields[2:] {
		if f == "" || strings.HasPrefix(f, "-") {
			continue
		}
		return f
	}
	return ""
}

// isArchiveSubcommand 判断 7z/rar 的位置子命令是否为指定字符（如 x=解压、e=提取）。
func isArchiveSubcommand(c string, want byte) bool {
	fields := strings.Fields(c)
	if len(fields) >= 2 {
		sub := fields[1]
		if len(sub) == 1 && sub[0] == want {
			return true
		}
	}
	return false
}

// hasShortFlag 判断命令短标志簇中是否含指定字符（如 tar 的 -x、gzip 的 -d）。
// 仅匹配单破折号短标志（-x、-xf、-xzf 等），不匹配长选项（--extract）。
func hasShortFlag(c string, flag byte) bool {
	for _, f := range strings.Fields(c) {
		if len(f) >= 2 && f[0] == '-' && f[1] != '-' {
			for i := 1; i < len(f); i++ {
				if f[i] == flag {
					return true
				}
			}
		}
	}
	return false
}

// hasTarExtractFlag 判断 tar 命令是否执行解压（-x / --extract，含短标志簇如 -xf）。
func hasTarExtractFlag(c string) bool {
	for _, f := range strings.Fields(c) {
		if f == "--extract" || f == "--extract-file" {
			return true
		}
		if len(f) >= 2 && f[0] == '-' && f[1] != '-' {
			for i := 1; i < len(f); i++ {
				if f[i] == 'x' {
					return true
				}
			}
		}
	}
	return false
}
