package doctor

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/keylatch/keylatch/internal/macright"
)

type rightRunner struct {
	out  string
	code int
	err  error
	got  []string
}

func (r *rightRunner) Run(_ context.Context, name string, args []string, _ []byte) ([]byte, []byte, int, error) {
	r.got = append([]string{name}, args...)
	return []byte(r.out), nil, r.code, r.err
}

func (r *rightRunner) RunEnv(ctx context.Context, name string, args []string, stdin []byte, _ []string) ([]byte, []byte, int, error) {
	return r.Run(ctx, name, args, stdin)
}

func TestPresenceRightProblem(t *testing.T) {
	ok := &rightRunner{out: macright.Plist}
	if got := presenceRightProblem(context.Background(), ok); got != "" {
		t.Fatalf("the installed right = %q", got)
	}
	if strings.Join(ok.got, " ") != "/usr/bin/security authorizationdb read dev.keylatch.presence" {
		t.Fatalf("ran %v", ok.got)
	}
	allow := &rightRunner{out: "<plist><dict><key>class</key><string>rule</string><key>rule</key><string>allow</string></dict></plist>"}
	if got := presenceRightProblem(context.Background(), allow); !strings.Contains(got, "class") {
		t.Fatalf("the allow rule = %q", got)
	}
	for _, r := range []*rightRunner{{code: 1}, {err: errors.New("no security")}} {
		if got := presenceRightProblem(context.Background(), r); !strings.Contains(got, "could not be read") {
			t.Fatalf("unreadable right = %q", got)
		}
	}
}

func TestPresenceRightRowWarnsWithTheReinstallCommand(t *testing.T) {
	if st := presenceRightRow(BrokerState{}); !st.Skipped {
		t.Fatalf("no broker: %+v", st)
	}
	if st := presenceRightRow(BrokerState{Installed: true}); st.Warn || !st.OK {
		t.Fatalf("a good right: %+v", st)
	}
	st := presenceRightRow(BrokerState{Installed: true, PresenceRight: "the right has class = rule"})
	if !st.Warn || !strings.Contains(st.Fix, "sudo keylatch broker install") || !strings.Contains(st.Detail, "class = rule") {
		t.Fatalf("a changed right: %+v", st)
	}
}
