package vulnfeed

import (
	"context"
	"fmt"
	"net/url"
	"time"

	"github.com/Autumn-27/artex/db"
)

// pocSearchResp 是 GitHub 仓库搜索结果（仅取用到的字段）。
type pocSearchResp struct {
	TotalCount int `json:"total_count"`
	Items      []struct {
		FullName    string `json:"full_name"`
		Description string `json:"description"`
		HTMLURL     string `json:"html_url"`
	} `json:"items"`
}

// FetchPoC 对传入的 CVE 列表逐一在 GitHub 搜索 PoC 仓库（对标破军「聚合 GitHub
// PoC 仓库」）。命中的 PoC 以 source='poc' 入库（cve_id + title=仓库名）。
// cves 由调用方给出（通常为最近回填窗口内新增的 CVE），并受单轮上限约束；
// GitHub search API 未认证 10 req/min / 认证 30 req/min，故按是否带 token 限速。
func (f *Fetcher) FetchPoC(ctx context.Context, cves []string) (*Result, error) {
	res := &Result{Source: SourcePoC}
	interval := 6 * time.Second // 未认证 10 req/min
	if f.cfg.GitHubToken != "" {
		interval = 2 * time.Second // 认证 30 req/min
	}
	for _, cve := range cves {
		if f.cfg.MaxItems > 0 && res.Fetched >= f.cfg.MaxItems {
			break
		}
		if res.Fetched > 0 {
			f.sleep(interval)
		}
		q := url.QueryEscape(cve + " poc")
		searchURL := fmt.Sprintf("https://api.github.com/search/repositories?q=%s&per_page=1", q)
		var resp pocSearchResp
		if err := f.getJSON(ctx, searchURL, SourcePoC, &resp); err != nil {
			res.Errors++
			if res.FirstErr == "" {
				res.FirstErr = err.Error()
			}
			// 搜索失败（限流/网络）不中断整体，继续下一个；调用方据 Errors 知悉。
			continue
		}
		if resp.TotalCount > 0 && len(resp.Items) > 0 {
			repo := resp.Items[0]
			res.Fetched++
			desc := repo.Description
			if repo.HTMLURL != "" {
				if desc != "" {
					desc = repo.HTMLURL + " | " + desc
				} else {
					desc = repo.HTMLURL
				}
			}
			f.save(ctx, res, db.VulnIntel{
				CVEID:       cve,
				Source:      string(SourcePoC),
				Title:       repo.FullName,
				Description: desc,
			})
		}
	}
	return res, nil
}
