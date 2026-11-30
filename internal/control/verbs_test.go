package control

import "testing"

func TestRouteOf(t *testing.T) {
	for _, tc := range []struct {
		name string
		verb string
		args []string
		want Route
	}{
		{"doctor", "doctor", nil, RouteExec},
		{"doctor flags", "doctor", []string{"--json"}, RouteExec},
		{"connection list", "connection", []string{"list", "--json"}, RouteExec},
		{"connection show", "connection", []string{"show", "openai"}, RouteExec},
		{"policy explain", "policy", []string{"explain", "openai"}, RouteExec},
		{"policy check", "policy", []string{"check", "github", "--as", "agent"}, RouteExec},
		{"policy import is gone", "policy", []string{"import", "dir"}, RouteLocal},
		{"policy alone", "policy", nil, RouteLocal},
		{"config backup returns values", "config", []string{"backup", "--output", "x"}, RouteValue},
		{"config get is local", "config", []string{"get"}, RouteLocal},
		{"connection add is local", "connection", []string{"add", "openai"}, RouteLocal},
		{"connection test is local", "connection", []string{"test"}, RouteLocal},
		{"run with a command is a session", "run", []string{"openai", "--", "env"}, RouteSession},
		{"run dry run executes", "run", []string{"openai", "--dry-run", "--", "env"}, RouteExec},
		{"run action executes", "run", []string{"openai", "--action", "list-models"}, RouteExec},
		{"run action equals form", "run", []string{"openai", "--action=list-models"}, RouteExec},
		{"run agent is never the daemon's", "run", []string{"--agent", "claude-code"}, RouteLocal},
		{"run agent equals form", "run", []string{"--agent=claude-code", "--", "--resume"}, RouteLocal},
		{"run agent with action stays local", "run", []string{"--agent", "claude-code", "--action", "x"}, RouteLocal},
		{"flag after -- belongs to the child", "run", []string{"openai", "--", "tool", "--agent", "x"}, RouteSession},
		{"action after -- belongs to the child", "run", []string{"openai", "--", "tool", "--action", "x"}, RouteSession},
		{"dry run false is not a dry run", "run", []string{"c", "--dry-run=false", "--", "sh"}, RouteSession},
		{"dry run true equals form", "run", []string{"c", "--dry-run=true"}, RouteExec},
		{"dry run garbage is ambiguous", "run", []string{"c", "--dry-run=maybe", "--", "sh"}, RouteSession},
		{"empty action is no action", "run", []string{"c", "--action="}, RouteSession},
		{"empty action separate", "run", []string{"c", "--action", "", "--", "sh"}, RouteSession},
		{"action with a child is a session", "run", []string{"c", "--action", "x", "--", "sh"}, RouteSession},
		{"param swallows dry-run", "run", []string{"c", "--param", "--dry-run", "--", "sh"}, RouteSession},
		{"extra swallows dry-run", "run", []string{"c", "--extra", "--dry-run", "--", "sh"}, RouteSession},
		{"namespace swallows action", "run", []string{"c", "--namespace", "--action=x"}, RouteSession},
		{"account swallows dry-run", "run", []string{"c", "--account", "--dry-run", "--", "sh"}, RouteSession},
		{"value flag without a value", "run", []string{"c", "--param"}, RouteSession},
		{"unknown flag is ambiguous", "run", []string{"c", "--bogus", "--dry-run", "--", "sh"}, RouteSession},
		{"dry run after a value flag", "run", []string{"c", "--param", "a=b", "--dry-run"}, RouteExec},
		{"agent with empty value is no agent", "run", []string{"--agent=", "c", "--dry-run"}, RouteExec},
		{"config flag before backup", "config", []string{"--json", "backup"}, RouteValue},
		{"config log level before backup", "config", []string{"--log-level", "debug", "backup"}, RouteValue},
		{"config unknown flag before backup fails closed", "config", []string{"--wat", "backup"}, RouteValue},
		{"config backup after dash is not backup", "config", []string{"get", "--", "backup"}, RouteLocal},
		{"connection flag before list", "connection", []string{"--json", "list"}, RouteExec},
		{"old verbs are gone", "status", nil, RouteLocal},
		{"old list", "list", nil, RouteLocal},
		{"old call", "call", []string{"openai", "list-models"}, RouteLocal},
		{"old mint", "mint", nil, RouteLocal},
		{"old get", "get", nil, RouteLocal},
		{"old key", "key", []string{"sign"}, RouteLocal},
	} {
		if got := RouteOf(tc.verb, tc.args); got != tc.want {
			t.Errorf("%s: RouteOf(%s %v) = %v, want %v", tc.name, tc.verb, tc.args, got, tc.want)
		}
	}
}

func TestCommandPath(t *testing.T) {
	for _, tc := range []struct {
		verb string
		args []string
		want string
	}{
		{"connection", []string{"list"}, "connection list"},
		{"connection", []string{"--json", "list"}, "connection list"},
		{"connection", []string{"--log-level", "debug", "list"}, "connection list"},
		{"connection", []string{"--log-level=debug", "list"}, "connection list"},
		{"config", []string{"--json", "backup"}, "config backup"},
		{"config", []string{"--log-level", "debug", "backup"}, "config backup"},
		{"config", []string{"--unknown", "backup"}, "config"},
		{"config", []string{"--", "backup"}, "config"},
		{"policy", []string{"explain", "x"}, "policy explain"},
		{"doctor", []string{"list"}, "doctor"},
		{"run", []string{"x"}, "run"},
	} {
		if got := CommandPath(tc.verb, tc.args); got != tc.want {
			t.Errorf("CommandPath(%s %v) = %q, want %q", tc.verb, tc.args, got, tc.want)
		}
	}
}
