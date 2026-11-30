package paths

import (
	"testing"

	"github.com/keylatch/keylatch/internal/winpeer"
)

func TestControlSocketIsAnAccountPipeOnWindows(t *testing.T) {
	sid, err := winpeer.Self()
	if err != nil {
		t.Fatal(err)
	}
	none := func(string) string { return "" }
	if got, want := ControlSocket(none), `\\.\pipe\keylatch-`+sid+"-control"; got != want {
		t.Fatalf("ControlSocket = %q, want %q", got, want)
	}
	other := func(k string) string {
		if k == "KEYLATCH_SOCKET" {
			return `\\.\pipe\other`
		}
		return ""
	}
	if got := ControlSocket(other); got != `\\.\pipe\other` {
		t.Fatalf("KEYLATCH_SOCKET not honoured: %q", got)
	}
}
