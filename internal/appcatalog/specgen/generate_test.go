package specgen

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func writeIndex(t *testing.T, dir, specURL string) string {
	t.Helper()
	index := map[string]any{"acme.com": map[string]any{
		"preferred": "1",
		"versions": map[string]any{"1": map[string]any{
			"swaggerUrl": specURL,
			"info": map[string]any{
				"title": "Acme", "x-providerName": "acme.com", "x-apisguru-categories": []string{"developer_tools"},
			},
		}},
	}}
	raw, err := json.Marshal(index)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "list.json")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestGenerateWritesCategoriesAndReport(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(swagger2Header))
	}))
	defer srv.Close()

	dir := t.TempDir()
	skip := filepath.Join(dir, "skip.txt")
	if err := os.WriteFile(skip, []byte("\nunrelated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var warned []string
	o := Options{
		Index:    writeIndex(t, dir, srv.URL+"/acme.json"),
		Specs:    filepath.Join(dir, "specs"),
		SkipFile: skip,
		Out:      filepath.Join(dir, "out"),
		Report:   filepath.Join(dir, "rep", "report.tsv"),
		Client:   srv.Client(),
		Warn:     func(s string) { warned = append(warned, s) },
	}
	if err := Generate(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if len(warned) != 0 {
		t.Fatalf("unexpected warnings: %v", warned)
	}
	files, _ := filepath.Glob(filepath.Join(o.Out, "*.jsonl"))
	if len(files) != 1 {
		t.Fatalf("category files = %v", files)
	}
	body, _ := os.ReadFile(files[0])
	if !bytes.Contains(body, []byte("api.acme.com")) {
		t.Fatalf("entry missing host: %s", body)
	}
	rep, err := os.ReadFile(o.Report)
	if err != nil || !strings.HasPrefix(string(rep), "acme.com\t") {
		t.Fatalf("report = %q, %v", rep, err)
	}
	info, err := os.Stat(files[0])
	if err != nil {
		t.Fatal(err)
	}
	// Windows does not report POSIX permission bits.
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("category file perms = %v", info.Mode())
	}
}

func TestGenerateWarnsOnFailedDownloads(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()

	dir := t.TempDir()
	var warned []string
	o := Options{
		Index:  writeIndex(t, dir, srv.URL+"/acme.json"),
		Specs:  filepath.Join(dir, "specs"),
		Out:    filepath.Join(dir, "out"),
		Report: filepath.Join(dir, "report.tsv"),
		Client: srv.Client(),
		Warn:   func(s string) { warned = append(warned, s) },
	}
	if err := Generate(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if len(warned) != 1 || !strings.Contains(warned[0], "spec downloads failed") {
		t.Fatalf("warnings = %v", warned)
	}
}

func TestGenerateErrors(t *testing.T) {
	dir := t.TempDir()
	good := writeIndex(t, dir, "https://specs.example.org/a.json")
	badIndex := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badIndex, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	blocker := filepath.Join(dir, "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	base := Options{Index: good, Specs: filepath.Join(dir, "s"), Out: filepath.Join(dir, "o"), Report: filepath.Join(dir, "r.tsv")}

	tests := []struct {
		name string
		edit func(*Options)
	}{
		{"missing option", func(o *Options) { o.Out = "" }},
		{"missing index file", func(o *Options) { o.Index = filepath.Join(dir, "none.json") }},
		{"missing skip file", func(o *Options) { o.SkipFile = filepath.Join(dir, "none.txt") }},
		{"unwritable directory", func(o *Options) { o.Out = filepath.Join(blocker, "out") }},
		{"malformed index", func(o *Options) { o.Index = badIndex }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := base
			tt.edit(&o)
			if err := Generate(context.Background(), o); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestWriteReport(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteReport(&buf, []Row{{Provider: "a.com", Status: "emitted"}, {Provider: "b.com", Status: "skipped", Reason: "no-https"}}); err != nil {
		t.Fatal(err)
	}
	if got, want := buf.String(), "a.com\temitted\t\nb.com\tskipped\tno-https\n"; got != want {
		t.Fatalf("report = %q, want %q", got, want)
	}
}

// The skip file lists app ids ("acme"), not provider names ("acme.com").
func TestGenerateSkipFileExcludesApp(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(swagger2Header))
	}))
	defer srv.Close()

	dir := t.TempDir()
	skip := filepath.Join(dir, "skip.txt")
	if err := os.WriteFile(skip, []byte("unrelated\nacme\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	o := Options{
		Index:    writeIndex(t, dir, srv.URL+"/acme.json"),
		Specs:    filepath.Join(dir, "specs"),
		SkipFile: skip,
		Out:      filepath.Join(dir, "out"),
		Report:   filepath.Join(dir, "report.tsv"),
		Client:   srv.Client(),
	}
	if err := Generate(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if files, _ := filepath.Glob(filepath.Join(o.Out, "*.jsonl")); len(files) != 0 {
		t.Fatalf("category files for a skipped app: %v", files)
	}
	rep, err := os.ReadFile(o.Report)
	if err != nil || !strings.HasPrefix(string(rep), "acme.com\tskipped\talready-covered") {
		t.Fatalf("report = %q, %v", rep, err)
	}
}
