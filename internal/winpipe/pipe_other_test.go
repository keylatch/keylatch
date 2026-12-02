//go:build !windows

package winpipe

import (
	"errors"
	"testing"
	"time"
)

// Off Windows there are no named pipes: every call reports ErrUnsupported or
// nothing, and none pretends to name a client.
func TestPipesAreUnsupportedOffWindows(t *testing.T) {
	if _, err := Listen(`\\.\pipe\x`, ""); !errors.Is(err, ErrUnsupported) {
		t.Errorf("Listen = %v", err)
	}
	if _, err := ListenMax(`\\.\pipe\x`, "", 1); !errors.Is(err, ErrUnsupported) {
		t.Errorf("ListenMax = %v", err)
	}
	if _, err := Dial(`\\.\pipe\x`, time.Millisecond); !errors.Is(err, ErrUnsupported) {
		t.Errorf("Dial = %v", err)
	}
	if Exists(`\\.\pipe\x`) {
		t.Error("a pipe exists off Windows")
	}
	var l Listener
	if _, err := l.Accept(); !errors.Is(err, ErrUnsupported) {
		t.Errorf("Accept = %v", err)
	}
	if err := l.Close(); err != nil {
		t.Errorf("Close = %v", err)
	}

	var c Conn
	if err := c.CloseWhenRead(); !errors.Is(err, ErrUnsupported) {
		t.Errorf("CloseWhenRead = %v", err)
	}
	if err := c.CloseWrite(); !errors.Is(err, ErrUnsupported) {
		t.Errorf("CloseWrite = %v", err)
	}
	if _, _, err := c.ClientProcess(); !errors.Is(err, ErrUnsupported) {
		t.Errorf("ClientProcess = %v", err)
	}
	if _, err := c.ClientSID(); !errors.Is(err, ErrUnsupported) {
		t.Errorf("ClientSID = %v", err)
	}
	if _, _, err := c.ClientToken(); !errors.Is(err, ErrUnsupported) {
		t.Errorf("ClientToken = %v", err)
	}
	if _, _, _, err := c.ClientTokenSession(); !errors.Is(err, ErrUnsupported) {
		t.Errorf("ClientTokenSession = %v", err)
	}
	if _, err := c.OwnerSID(); !errors.Is(err, ErrUnsupported) {
		t.Errorf("OwnerSID = %v", err)
	}
	if _, err := c.ServerProcess(); !errors.Is(err, ErrUnsupported) {
		t.Errorf("ServerProcess = %v", err)
	}
	if c.Accepted() != 0 {
		t.Error("a connection off Windows has an accept time")
	}
}
