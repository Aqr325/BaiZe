package agent

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestArchiveExtractPathParsing(t *testing.T) {
	wd := t.TempDir()
	cases := []struct {
		cmd  string
		want string
	}{
		{`unzip backup.zip`, filepath.Join(wd, "backup.zip")},
		{`unzip -o password.zip`, filepath.Join(wd, "password.zip")},
		{`tar -xf archive.tar`, filepath.Join(wd, "archive.tar")},
		{`tar -xzf archive.tar.gz`, filepath.Join(wd, "archive.tar.gz")},
		{`7z x secret.7z`, filepath.Join(wd, "secret.7z")},
		{`gunzip data.gz`, filepath.Join(wd, "data.gz")},
		{`gzip -d data.gz`, filepath.Join(wd, "data.gz")},
	}
	for _, c := range cases {
		got := archiveExtractPath(c.cmd, wd)
		if got != c.want {
			t.Errorf("archiveExtractPath(%q) = %q, want %q", c.cmd, got, c.want)
		}
	}
	// 列表类（-t/-tf）不应被当作解压
	if p := archiveExtractPath(`tar -tf listing.tar`, wd); p != "" {
		t.Errorf("tar -tf 不应被当作解压，got %q", p)
	}
	if p := archiveExtractPath(`cat notes.txt`, wd); p != "" {
		t.Errorf("非归档命令不应命中，got %q", p)
	}
}

func makeTestZip(t *testing.T, path string, entries map[string]string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	for name, content := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestGuardArchiveBombDetectsHighRatioZip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "password.zip")
	// 大量重复字节 → 高压缩比，模拟 zip 炸弹
	makeTestZip(t, path, map[string]string{"data.bin": strings.Repeat("A", 5<<20)})
	cmd := "unzip " + path
	av := guardArchiveBomb(cmd, "")
	if av.Action != "deny" {
		t.Fatalf("高压缩比 zip 应被拒，got %+v", av)
	}
	if !strings.Contains(av.Reason, "压缩比") {
		t.Errorf("deny 原因应说明压缩比，got %q", av.Reason)
	}
}

func TestGuardArchiveBombAllowsNormalZip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "normal.zip")
	makeTestZip(t, path, map[string]string{"a.txt": "hello world", "b.txt": "another file"})
	av := guardArchiveBomb("unzip "+path, "")
	if av.Action != "" {
		t.Fatalf("正常 zip 应放行，got %+v", av)
	}
}

func TestGuardArchiveBombNonArchiveCommand(t *testing.T) {
	av := guardArchiveBomb("cat /etc/passwd", "")
	if av.Action != "" {
		t.Fatalf("非归档命令应放行，got %+v", av)
	}
	av = guardArchiveBomb("curl -s http://example.com/x.zip -o /tmp/x.zip", "")
	if av.Action != "" {
		t.Fatalf("仅下载未解压应放行，got %+v", av)
	}
}

func TestGuardArchiveBombMissingArchive(t *testing.T) {
	// 归档不存在时无法核验，应放行交由其他守卫处理
	av := guardArchiveBomb("unzip /no/such/file.zip", "")
	if av.Action != "" {
		t.Fatalf("归档不存在应放行，got %+v", av)
	}
}
