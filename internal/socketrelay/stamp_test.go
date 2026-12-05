package socketrelay

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/version"
)

func TestProtocolVersionMatchesTheDaemons(t *testing.T) {
	if protocolVersion != brokerapi.ProtocolVersion {
		t.Fatalf("relay speaks protocol %d, the daemon %d", protocolVersion, brokerapi.ProtocolVersion)
	}
}

func TestStampRequestAddsTheRelaysVersion(t *testing.T) {
	old := version.Version
	version.Version = "0.1.4"
	t.Cleanup(func() { version.Version = old })

	got := stampRequest([]byte(`{"op":"exec","verb":"connection","args":["list"]}` + "\n"))
	if !bytes.HasSuffix(got, []byte("\n")) {
		t.Fatalf("stamped line %q lost its newline", got)
	}
	var req map[string]any
	if err := json.Unmarshal(got, &req); err != nil {
		t.Fatal(err)
	}
	if req["proto"] != float64(protocolVersion) || req["client_version"] != "0.1.4" {
		t.Errorf("stamped %v, want proto %d and client_version 0.1.4", req, protocolVersion)
	}
	if req["op"] != "exec" || req["verb"] != "connection" {
		t.Errorf("stamping changed the request: %v", req)
	}
}

func TestStampRequestLeavesOtherLinesAlone(t *testing.T) {
	for name, line := range map[string]string{
		"already versioned": `{"op":"exec","proto":1,"client_version":"0.2.0"}` + "\n",
		"version only":      `{"op":"exec","client_version":"0.2.0"}` + "\n",
		"not json":          "hello\n",
		"not an object":     `["op"]` + "\n",
		"empty":             "\n",
	} {
		if got := stampRequest([]byte(line)); string(got) != line {
			t.Errorf("%s: %q became %q", name, line, got)
		}
	}
}

func TestForwardStampsOnlyTheFirstLine(t *testing.T) {
	chunk := `{"data":"aGk="}` + "\n"
	var out bytes.Buffer
	if err := forward(&out, strings.NewReader(`{"op":"contained"}`+"\n"+chunk)); err != nil {
		t.Fatal(err)
	}
	first, rest, _ := strings.Cut(out.String(), "\n")
	if !strings.Contains(first, `"proto"`) {
		t.Errorf("first line %q was not stamped", first)
	}
	if rest != chunk {
		t.Errorf("later frames changed: %q", rest)
	}
}

func TestForwardPassesAnOversizedFirstLineThrough(t *testing.T) {
	line := `{"op":"exec","args":["` + strings.Repeat("a", maxRequestLine) + `"]}` + "\n"
	var out bytes.Buffer
	if err := forward(&out, strings.NewReader(line)); err != nil {
		t.Fatal(err)
	}
	if out.String() != line {
		t.Errorf("an oversized line was changed (%d bytes in, %d out)", len(line), out.Len())
	}
}
