package onboarding

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// approved is the set of commands onboarding may name, with the flags each
// takes and, for a flag that takes a value, the values it accepts.
var approved = map[string]map[string][]string{
	"setup":                {"--vault": {"keychain", "1password", "bitwarden"}, "--connect": nil, "--broker": {"auto", "yes", "no"}, "--agents": nil, "--yes": {}},
	"setup vault":          {},
	"setup agent":          {},
	"setup docker":         {"--agent": nil},
	"setup devcontainer":   {},
	"setup broker":         {},
	"setup github":         {"--org": nil, "--replace": {}},
	"setup sbx":            {},
	"setup vm":             {"--choose": {}},
	"doctor vm":            {},
	"gateway status":       {},
	"connection add":       {"--provider-ref": nil},
	"doctor":               {"--fix": {}},
	"run":                  {"--agent": nil},
	"gateway up":           {},
	"gateway token create": {"--allow": nil},
	"broker adopt":         {},
	"health":               {},
	"policy allow":         {"--as": nil, "--runtime": nil},
}

var (
	commandRE = regexp.MustCompile(`\bkeylatch ((?:[a-z][a-z0-9-]*|--?[a-z][a-z-]*|<[^<>]+>|--)(?: (?:[a-z][a-z0-9-]*|--?[a-z][a-z-]*|<[^<>]+>|--))*)`)
	flagRE    = regexp.MustCompile(`--[a-z][a-z-]*`)
)

// checkCommand returns what is wrong with the command that starts after the
// word "keylatch", or "". Strict also rejects words that are not part of the
// command, so a whole string can be checked.
func checkCommand(words []string, strict bool) string {
	best := ""
	for c := range approved {
		cw := strings.Fields(c)
		if len(cw) > len(words) || len(cw) <= len(strings.Fields(best)) {
			continue
		}
		if strings.Join(words[:len(cw)], " ") == c {
			best = c
		}
	}
	if best == "" {
		return "not an approved command: keylatch " + strings.Join(words, " ")
	}
	rest := words[len(strings.Fields(best)):]
	flags := approved[best]
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		switch {
		case w == "--":
			return "" // the rest is the program that run starts
		case strings.HasPrefix(w, "--"):
			vals, ok := flags[w]
			if !ok {
				return "flag " + w + " is not approved for keylatch " + best
			}
			if vals != nil && len(vals) == 0 {
				continue // a switch
			}
			if i+1 < len(rest) && !strings.HasPrefix(rest[i+1], "-") {
				i++
				v := rest[i]
				if vals != nil && !strings.HasPrefix(v, "<") && !slices.Contains(vals, v) && strict {
					return "value " + v + " is not accepted by " + w
				}
			}
		case strings.HasPrefix(w, "<"):
		case strict:
			return "unexpected word " + w + " after keylatch " + best
		default:
			return "" // prose follows the command
		}
	}
	return ""
}

// strings returns every string in a decoded JSON value.
func leaves(v any, out *[]string) {
	switch x := v.(type) {
	case string:
		*out = append(*out, x)
	case []any:
		for _, e := range x {
			leaves(e, out)
		}
	case map[string]any:
		for _, e := range x {
			leaves(e, out)
		}
	}
}

func allCopy(t *testing.T) []string {
	t.Helper()
	data, err := JSON()
	if err != nil {
		t.Fatal(err)
	}
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	var out []string
	leaves(v, &out)
	out = append(out, BrokerAdoptHint, BrokerUnavailable)
	return out
}

func TestCommandCheckerRejects(t *testing.T) {
	for _, bad := range []string{
		"launch claude",
		"setup --headless",
		"setup --backend bw",
		"status",
		"doctor --repair",
		"setup --vault vim",
		"gateway token create --actor <actor>",
	} {
		words := strings.Fields(bad)
		if checkCommand(words, true) == "" {
			t.Errorf("%q passed", bad)
		}
	}
	for _, good := range []string{
		"setup --vault keychain --yes",
		"run <conn> -- <command>",
		"gateway token create <actor>",
		"setup agent <name>",
	} {
		words := strings.Fields(good)
		if msg := checkCommand(words, true); msg != "" {
			t.Errorf("%q: %s", good, msg)
		}
	}
}

func TestCopyNamesOnlyApprovedCommands(t *testing.T) {
	for _, s := range allCopy(t) {
		for _, m := range commandRE.FindAllStringSubmatch(s, -1) {
			if msg := checkCommand(strings.Fields(m[1]), false); msg != "" {
				t.Errorf("%s\n  in: %s", msg, s)
			}
		}
		for _, f := range flagRE.FindAllString(s, -1) {
			if f == "--headless" || f == "--backend" {
				t.Errorf("retired flag %s in: %s", f, s)
			}
		}
	}
}

func TestCopyNamesOnlyApprovedDockerCommands(t *testing.T) {
	for _, s := range allCopy(t) {
		for i := 0; ; {
			j := strings.Index(s[i:], "docker compose ")
			if j < 0 {
				break
			}
			i += j
			ok := slices.ContainsFunc(DockerCommandPrefixes, func(p string) bool { return strings.HasPrefix(s[i:], p) })
			if !ok {
				t.Errorf("not an approved Docker command: %.60s\n  in: %s", s[i:], s)
			}
			i += len("docker compose ")
		}
	}
}
