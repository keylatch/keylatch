//go:build unix

package cli

import (
	"errors"
	"strings"
	"testing"
)

func TestMacEnrollRefusesAProgramTheBrokerWouldRefuse(t *testing.T) {
	f, m := macFixture(t)
	prev := macCheckProgram
	macCheckProgram = func(program []string) error {
		return errors.New(program[0] + " is owned by uid 501; an enrolled service has to live where only root can write")
	}
	t.Cleanup(func() { macCheckProgram = prev })
	err := f.run(t, enrollWorker...)
	if err == nil || !strings.Contains(err.Error(), "owned by uid 501") {
		t.Fatalf("enroll = %v", err)
	}
	if len(m.events) != 0 {
		t.Fatalf("the system was touched before the refusal: %v", m.events)
	}
}

func TestMacEnrollRefusesControlCharacters(t *testing.T) {
	f, m := macFixture(t)
	err := f.run(t, "enroll", "app-db", "--unit", "worker.service", "--", "/usr/local/libexec/worker", "--name=a\nb")
	if err == nil || !strings.Contains(err.Error(), "control character") {
		t.Fatalf("enroll = %v", err)
	}
	if m.has("broker enroll") || len(m.accounts) != 0 {
		t.Fatalf("enrolled: %v %v", m.accounts, m.events)
	}
}
