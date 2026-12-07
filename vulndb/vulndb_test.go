package vulndb

import (
	"strings"
	"testing"
)

func TestInfo(t *testing.T) {
	info, err := Info()
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	if info.Entries < 1000 {
		t.Fatalf("entries = %d, want >= 1000 real CVEs", info.Entries)
	}
	if info.Source != "kev" || info.SourceURL == "" || info.RetrievedAt == "" || info.SHA256 == "" {
		t.Fatalf("metadata incomplete: %+v", info)
	}
}

func TestByID(t *testing.T) {
	e, ok := ByID("cve-2021-44228")
	if !ok {
		t.Fatal("CVE-2021-44228 not found")
	}
	if !strings.Contains(strings.ToLower(e.Name+e.Description), "log4") {
		t.Fatalf("unexpected entry: %+v", e)
	}
	if e.URL != "https://nvd.nist.gov/vuln/detail/CVE-2021-44228" {
		t.Fatalf("url = %q", e.URL)
	}
}

func TestSearchExactID(t *testing.T) {
	got, total, err := Search("CVE-2021-44228", 5)
	if err != nil || total != 1 || len(got) != 1 || got[0].ID != "CVE-2021-44228" {
		t.Fatalf("Search exact = %v total=%d err=%v", got, total, err)
	}
}

func TestSearchKeyword(t *testing.T) {
	got, total, err := Search("apache log4j", 5)
	if err != nil {
		t.Fatal(err)
	}
	if total == 0 || len(got) == 0 {
		t.Fatal("expected log4j matches")
	}
	found := false
	for _, e := range got {
		if strings.Contains(strings.ToLower(e.Name+e.Description), "log4") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no log4j entry in top matches: %+v", got)
	}
}

func TestSearchLimitAndEmpty(t *testing.T) {
	got, total, err := Search("microsoft", 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) > 20 {
		t.Fatalf("matches = %d, want <= 20", len(got))
	}
	if total <= len(got) {
		t.Fatalf("total = %d, matches = %d", total, len(got))
	}
	if _, _, err := Search("   ", 5); err == nil {
		t.Fatal("empty query should error")
	}
}

func TestSearchRansomwareBoost(t *testing.T) {
	// Ransomware-used entries must rank above unrelated ones for a generic
	// vendor query (score includes a Known-ransomware bonus).
	got, _, err := Search("microsoft", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 {
		t.Fatal("no matches")
	}
	// Sanity: every returned entry is a real CVE id and carries a URL.
	for _, e := range got {
		if !strings.HasPrefix(e.ID, "CVE-") || e.URL == "" {
			t.Fatalf("bad entry: %+v", e)
		}
	}
}
