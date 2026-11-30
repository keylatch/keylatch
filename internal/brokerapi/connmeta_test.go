package brokerapi

import "testing"

func TestIsConnectionMetaPath(t *testing.T) {
	for p, want := range map[string]bool{
		"default/ai/openai/meta":    true,
		"work/dev/github/meta":      true,
		"default/ai/openai/api_key": false,
		"default/ai/meta":           false,
		"default/ai/openai/x/meta":  false,
		"default//openai/meta":      false,
		"../ai/openai/meta":         false,
	} {
		if got := IsConnectionMetaPath(p); got != want {
			t.Errorf("IsConnectionMetaPath(%q) = %v, want %v", p, got, want)
		}
	}
}

func TestDecodeConnectionMetaRefusesAForeignRecord(t *testing.T) {
	for name, tc := range map[string]struct{ path, raw string }{
		"not JSON":            {"default/ai/openai/meta", "sk-plain-value"},
		"another provider":    {"default/ai/openai/meta", `{"provider":"github","namespace":"default"}`},
		"another namespace":   {"default/ai/openai/meta", `{"provider":"openai","namespace":"work"}`},
		"a field path":        {"default/ai/openai/api_key", `{"provider":"openai","namespace":"default"}`},
		"a field path name":   {"default/ai/openai/meta", `{"provider":"openai","namespace":"default","fields":["a b"]}`},
		"a control character": {"default/ai/openai/meta", "{\"provider\":\"openai\",\"namespace\":\"default\",\"account\":\"a\\u0007b\"}"},
	} {
		if _, err := DecodeConnectionMeta(tc.path, []byte(tc.raw)); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
	m, err := DecodeConnectionMeta("default/ai/openai/meta", []byte(`{"provider":"openai","namespace":"default","account":"work laptop","fields":["api_key"],"extra":"dropped"}`))
	if err != nil || m.Provider != "openai" || len(m.Fields) != 1 || m.Account != "work laptop" {
		t.Fatalf("a real record: %+v, %v", m, err)
	}
}

func TestConnectionMetaRequestNeedsAMetadataPath(t *testing.T) {
	if err := (Request{Op: OpConnectionMeta, Path: "default/ai/openai/api_key"}).Validate(); err == nil {
		t.Fatal("a field path was accepted")
	}
	if err := (Request{Op: OpConnectionMeta, Path: "default/ai/openai/meta"}).Validate(); err != nil {
		t.Fatal(err)
	}
}
