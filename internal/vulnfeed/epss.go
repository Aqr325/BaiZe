package vulnfeed

import (
	"bufio"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// SourceEPSS 是 EPSS 评分的源标记（EPSS 不新增 vuln_intel 行，只更新已有行的
// epss_score/epss_percentile 列，因此不落 source 值；仅用于 Result 统计标记）。
const SourceEPSS Source = "epss"

// epssURL 是 FIRST EPSS 每日全量评分 CSV（gzip）。格式：cve_id,epss,percentile，
// 首行表头。全量约 40 万行 / 数十 MB，流式读取不整包缓冲。
const epssURL = "https://epss.cyentia.com/feed/epss_scores.csv.gz"

// FetchEPSS 拉取 EPSS 每日评分，仅更新库内已有 CVE（对标破军「同步 EPSS 每日
// 评分」：只更新库内已有 CVE，用于 search_vulns 排序 KEV > EPSS > 版本区间 > CVSS）。
// 返回的 Result.Upserted 是实际更新行数。
func (f *Fetcher) FetchEPSS(ctx context.Context) (*Result, error) {
	res := &Result{Source: SourceEPSS}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, epssURL, nil)
	if err != nil {
		return res, err
	}
	req.Header.Set("Accept", "application/octet-stream")
	req.Header.Set("User-Agent", "BaiZe-vulnfeed/1.0")
	resp, err := f.client.Do(req)
	if err != nil {
		return res, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return res, &httpError{status: resp.StatusCode, url: epssURL}
	}
	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		return res, err
	}
	defer gz.Close()

	scores := make(map[string]db.EpssScore)
	reader := bufio.NewReader(gz)
	first := true
	for {
		line, err := reader.ReadString('\n')
		if err != nil && err != io.EOF {
			return res, err
		}
		line = strings.TrimSpace(line)
		if line != "" {
			if first {
				first = false
				// 跳过表头行（cve_id,epss,percentile）
				if !strings.HasPrefix(strings.ToUpper(line), "CVE-") {
					if err == io.EOF {
						break
					}
					continue
				}
			}
			fields := strings.Split(line, ",")
			if len(fields) >= 3 {
				cve := strings.ToUpper(strings.TrimSpace(fields[0]))
				if strings.HasPrefix(cve, "CVE-") {
					score, _ := strconv.ParseFloat(strings.TrimSpace(fields[1]), 64)
					pct, _ := strconv.ParseFloat(strings.TrimSpace(fields[2]), 64)
					scores[cve] = db.EpssScore{Score: score, Percentile: pct}
					res.Fetched++
				}
			}
		}
		if err == io.EOF {
			break
		}
	}
	if f.store != nil {
		n, uerr := f.store.UpdateEpssScores(ctx, scores)
		if uerr != nil {
			res.Errors++
			res.FirstErr = uerr.Error()
			return res, nil
		}
		res.Upserted = n
	} else {
		res.Upserted = len(scores)
	}
	return res, nil
}

// httpError 是带状态码的请求错误，便于调用方区分限流/网络。
type httpError struct {
	status int
	url    string
}

func (e *httpError) Error() string {
	return "HTTP " + strconv.Itoa(e.status) + " from " + e.url
}
