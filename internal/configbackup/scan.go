package configbackup

import (
	"bufio"
	"bytes"
	"fmt"
	"regexp"
	"strings"

	"github.com/keylatch/keylatch/internal/masking"
)

// canaryMarker matches the canaries keylatch injects into runs
// (klc-canary-<provider>-<16 hex>); the same pattern `keylatch scan` uses.
var canaryMarker = regexp.MustCompile(`klc-canary-[a-z0-9_]+-[0-9a-f]{16}`)

// sentinelMarker matches the fixed sentinels the leak tests plant
// (KEYLATCH_CANARY_<AREA>_0xDEADBEEF).
var sentinelMarker = regexp.MustCompile(`KEYLATCH_CANARY_[A-Z]+_0x[0-9A-F]+`)

// minKnownValueLen is the shortest value read back from a backend that the
// scan looks for. Shorter values (a "1", a "true") would match ordinary
// configuration text and refuse every backup.
const minKnownValueLen = 6

// Finding is one thing the scan refused. It names the file, the line and the
// kind of match, never the matched text.
type Finding struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Kind string `json:"kind"`
}

func (f Finding) String() string { return fmt.Sprintf("%s:%d (%s)", f.File, f.Line, f.Kind) }

// ScanError is returned when a backup's content holds a credential.
type ScanError struct{ Findings []Finding }

func (e *ScanError) Error() string {
	parts := make([]string, len(e.Findings))
	for i, f := range e.Findings {
		parts[i] = f.String()
	}
	return "the configuration holds what looks like a secret value, so no backup was written: " + strings.Join(parts, ", ")
}

// Scan looks for credentials in files: a credential in a known format, a
// keylatch canary or test sentinel, or any of known (values read back from
// the backend). It returns a *ScanError naming every finding, or nil.
func Scan(files []File, known [][]byte) error {
	var findings []Finding
	for _, f := range files {
		findings = append(findings, scanFile(f, known)...)
	}
	if len(findings) > 0 {
		return &ScanError{Findings: findings}
	}
	return nil
}

func scanFile(f File, known [][]byte) []Finding {
	var out []Finding
	sc := bufio.NewScanner(bytes.NewReader(f.Data))
	sc.Buffer(make([]byte, 0, 64<<10), maxFileSize+1)
	for n := 1; sc.Scan(); n++ {
		line := sc.Bytes()
		switch {
		case canaryMarker.Match(line) || sentinelMarker.Match(line):
			out = append(out, Finding{f.Name, n, "canary"})
		case masking.RedactForLog(string(line)) != string(line):
			out = append(out, Finding{f.Name, n, "credential"})
		}
	}
	if sc.Err() != nil {
		out = append(out, Finding{f.Name, 0, "unreadable"})
	}
	// A value read back from the backend may span lines (a PEM key), so it is
	// looked for in the whole file.
	for _, v := range known {
		v = bytes.TrimSpace(v)
		if len(v) < minKnownValueLen {
			continue
		}
		if i := bytes.Index(f.Data, v); i >= 0 {
			out = append(out, Finding{f.Name, bytes.Count(f.Data[:i], []byte("\n")) + 1, "backend value"})
		}
	}
	return out
}
