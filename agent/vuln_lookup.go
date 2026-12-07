package agent

import (
	"context"
	"encoding/json"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/vulndb"
	actool "github.com/Autumn-27/norma/tool"
)

// vulnLookup is the agent's door to a REAL vulnerability library. Two layers:
//
//   - offline: an embedded CISA KEV snapshot (1814 CVEs known to be exploited
//     in the wild). Always available, no network, no DB — this is what makes
//     the tool useful inside the air-gapped托管 benchmark sandbox.
//   - live: the vuln_intel PG table, populated on demand by
//     POST /api/vuln-intel/sync from NVD + CISA KEV + GitHub Advisory. Adds
//     fresh CVEs, CVSS scores and severity. Fail-open: an empty/unreachable DB
//     degrades to the offline layer instead of breaking a run.
//
// Results are merged by CVE id (live row wins for severity/CVSS). The tool is
// read-only: it never syncs the feed itself — syncing is an explicit operator
// action, keeping agent egress policy intact.
func (t *ToolSet) vulnLookup() actool.CoreTool {
	return readTool("vuln_lookup",
		"Query a REAL vulnerability library to guide exploitation. Two layers are merged: an embedded offline CISA KEV snapshot (CVEs confirmed exploited in the wild) and, when available, the live NVD/KEV/GHSA feed (adds CVSS/severity). Params: query (CVE id such as CVE-2021-44228, or keywords such as product/vendor/weakness, e.g. 'apache log4j' or 'spring4shell'), limit (default 5, max 20), layer (offline|live|all, default all). Use it BEFORE crafting a payload: match the target's fingerprint to known exploited CVEs, pick a concrete test path, then VERIFY on the target — a CVE hit is a lead, never proof of vulnerability. Cite the CVE id when reporting a finding. Read-only: does not fetch from the network.",
		obj(map[string]any{
			"query": str("CVE id or keywords (product, vendor, weakness); required"),
			"limit": intp("maximum merged matches, default 5, max 20"),
			"layer": str("which layer to query: all (default), offline (embedded KEV), live (vuln_intel DB)"),
		}, "query"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Query string `json:"query"`
				Limit int    `json:"limit"`
				Layer string `json:"layer"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			q := strings.TrimSpace(a.Query)
			if q == "" {
				return actool.Errorf("query is required"), nil
			}
			limit := a.Limit
			if limit <= 0 {
				limit = 5
			}
			if limit > 20 {
				limit = 20
			}
			layer := strings.ToLower(strings.TrimSpace(a.Layer))
			if layer == "" {
				layer = "all"
			}
			if layer != "all" && layer != "offline" && layer != "live" {
				return actool.Errorf("layer must be all/offline/live, got " + layer), nil
			}

			type hit struct {
				CVEID       string   `json:"cve_id"`
				Title       string   `json:"title"`
				Vendor      string   `json:"vendor,omitempty"`
				Product     string   `json:"product,omitempty"`
				Severity    string   `json:"severity,omitempty"`
				CVSS        float64  `json:"cvss,omitempty"`
				Source      string   `json:"source"`
				Description string   `json:"description,omitempty"`
				CWE         []string `json:"cwe,omitempty"`
				DateAdded   string   `json:"date_added,omitempty"`
				URL         string   `json:"url,omitempty"`
				Ransomware  string   `json:"ransomware,omitempty"`
				score       int
			}
			byID := map[string]*hit{}
			upsert := func(h hit) {
				id := strings.ToUpper(strings.TrimSpace(h.CVEID))
				if id == "" {
					return
				}
				h.CVEID = id
				if old, ok := byID[id]; ok {
					// Live rows win on severity/CVSS; keep the richer description.
					if h.Source == "live" || old.Source == "offline" {
						if h.Severity != "" {
							old.Severity = h.Severity
						}
						if h.CVSS > 0 {
							old.CVSS = h.CVSS
						}
						if h.Source == "live" {
							old.Source = "live+offline"
						}
						if len(h.CWE) > len(old.CWE) {
							old.CWE = h.CWE
						}
					}
					return
				}
				byID[id] = &h
			}

			var offlineTotal, liveTotal int
			var liveErr string
			if layer == "all" || layer == "offline" {
				entries, total, err := vulndb.Search(q, limit)
				if err != nil {
					offlineTotal = -1
				} else {
					offlineTotal = total
					for i, e := range entries {
						upsert(hit{
							CVEID: e.ID, Title: e.Name, Vendor: e.Vendor, Product: e.Product,
							Source: "offline-kev", Description: e.Description, CWE: e.Category,
							DateAdded: e.Status, URL: e.URL, Ransomware: e.Ransomware,
							score: 1000 - i,
						})
					}
				}
			}
			if (layer == "all" || layer == "live") && t.vulnIntel() != nil {
				rows, err := t.vulnIntel().Search(ctx, q, limit)
				if err != nil {
					liveErr = err.Error() // fail-open: still return offline results
				} else {
					liveTotal = len(rows)
					for i, v := range rows {
						upsert(hit{
							CVEID: v.CVEID, Title: v.Title, Severity: v.Severity, CVSS: v.CVSS,
							Source: "live", Description: v.Description, score: 2000 - i,
						})
					}
				}
			} else if layer == "live" && t.vulnIntel() == nil {
				liveErr = "live vuln_intel store is not available on this agent"
			}

			matches := make([]hit, 0, len(byID))
			for _, h := range byID {
				matches = append(matches, *h)
			}
			// Rank: exact CVE id first, then live-hit, then offline relevance,
			// then severity. Deterministic order matters for tool-output caching.
			sevRank := map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1}
			sort.Slice(matches, func(i, j int) bool {
				a, b := matches[i], matches[j]
				exactA := strings.EqualFold(a.CVEID, q)
				exactB := strings.EqualFold(b.CVEID, q)
				if exactA != exactB {
					return exactA
				}
				if a.score != b.score {
					return a.score > b.score
				}
				if sevRank[a.Severity] != sevRank[b.Severity] {
					return sevRank[a.Severity] > sevRank[b.Severity]
				}
				return a.CVEID < b.CVEID
			})
			if len(matches) > limit {
				matches = matches[:limit]
			}

			info, infoErr := vulndb.Info()
			provenance := ""
			if infoErr == nil {
				provenance = info.Title + " (retrieved " + info.RetrievedAt + ", " +
					strconv.Itoa(info.Entries) + " CVEs)"
			}
			out := map[string]any{
				"query":         q,
				"matches":       matches,
				"total":         len(matches),
				"offline_total": offlineTotal,
				"live_total":    liveTotal,
				"library":       provenance,
				"hint":          "A CVE match is a lead, not proof. Verify against the target before reporting a finding.",
			}
			if liveErr != "" {
				out["live_error"] = liveErr
			}
			if len(matches) == 0 {
				out["guidance"] = "No CVE matched. Fall back to knowledge_lookup (wstg/cwe/attack) for a generic test path, then fingerprint the target more precisely and retry."
			}
			return jsonResult(out)
		})
}

// vulnIntel returns the live vulnerability-intel store when the ToolSet has an
// asset store wired (all task-bearing agents do). Nil otherwise — the tool
// then runs on the offline KEV layer alone.
func (t *ToolSet) vulnIntel() *db.VulnIntelStore {
	if t == nil || t.as == nil {
		return nil
	}
	return t.as.VulnIntel()
}
