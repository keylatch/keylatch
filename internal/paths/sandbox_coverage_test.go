package paths

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stateFuncs are the exported path functions that return Keylatch state.
var stateFuncs = map[string]func(Lookup) string{
	"ConfigDir": ConfigDir, "Config": Config, "Vault": Vault, "Audit": Audit, "AuditSalt": AuditSalt, "AuditKeyWrapped": AuditKeyWrapped,
	"Policy": Policy, "PolicyDir": PolicyDir, "Grants": Grants, "GrantsDir": GrantsDir, "GrantAccessorKey": GrantAccessorKey,
	"Actors": Actors, "Projects": Projects, "CustomSecrets": CustomSecrets, "KeyringDir": KeyringDir, "SessionTicketKey": SessionTicketKey,
	"KeyringPath": KeyringPath, "LegacyKeyringPath": LegacyKeyringPath, "ResolveKeyringPath": ResolveKeyringPath, "KeyringIdentityPath": KeyringIdentityPath,
	"GatewayDir": GatewayDir, "GatewayConfig": GatewayConfig, "GatewaySigningKey": GatewaySigningKey, "GatewaySigningKeyWrapped": GatewaySigningKeyWrapped,
	"GatewayPID": GatewayPID, "GatewayLog": GatewayLog, "GatewayTokens": GatewayTokens, "GatewayRules": GatewayRules,
	"ApprovalsDir": ApprovalsDir, "Sessions": Sessions, "Receipts": Receipts, "DaemonState": DaemonState,
	"BrokerAdopted": BrokerAdopted, "KeyOperations": KeyOperations,
}

// socketFuncs are deliberately not denied.
var socketFuncs = []string{"ControlSocket", "BrokerSocket", "SSHAgentSocket"}

func covered(denies []string, p string) bool {
	for _, d := range denies {
		if p == d || strings.HasPrefix(p, d+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// TestSandboxReadDeniesCoverEveryStatePath fails when a new exported
// func(Lookup) string is added to paths.go without being classified here.
func TestSandboxReadDeniesCoverEveryStatePath(t *testing.T) {
	src, err := os.ReadFile("paths.go")
	require.NoError(t, err)
	file, err := parser.ParseFile(token.NewFileSet(), "paths.go", src, 0)
	require.NoError(t, err)
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || !fn.Name.IsExported() || fn.Recv != nil || fn.Type.Params.NumFields() != 1 || fn.Type.Results.NumFields() != 1 {
			continue
		}
		if id, ok := fn.Type.Params.List[0].Type.(*ast.Ident); !ok || id.Name != "Lookup" {
			continue
		}
		_, state := stateFuncs[fn.Name.Name]
		assert.True(t, state || contains(socketFuncs, fn.Name.Name), "%s is neither a state path nor a socket: classify it in sandbox_coverage_test.go and SandboxReadDenies", fn.Name.Name)
	}

	// Every override moved out of ConfigDir, then none set.
	overrides := map[string]string{}
	for _, m := range regexp.MustCompile(`env\("(KEYLATCH_[A-Z_]+)"\)`).FindAllStringSubmatch(string(src), -1) {
		overrides[m[1]] = filepath.Join(string(filepath.Separator)+"moved", strings.ToLower(m[1]))
	}
	for _, name := range []string{"KEYLATCH_SOCKET", "KEYLATCH_BROKER_SOCKET", "KEYLATCH_SSH_AGENT_SOCKET", "KEYLATCH_CONFIG_DIR"} {
		delete(overrides, name)
	}
	for label, lookup := range map[string]Lookup{
		"defaults":  func(string) string { return "" },
		"overrides": func(k string) string { return overrides[k] },
		"config dir moved": func(k string) string {
			if k == "KEYLATCH_CONFIG_DIR" {
				return filepath.Join(string(filepath.Separator)+"moved", "cfg")
			}
			return ""
		},
	} {
		denies := SandboxReadDenies(lookup)
		for name, fn := range stateFuncs {
			assert.True(t, covered(denies, fn(lookup)), "%s: %s = %s is not denied", label, name, fn(lookup))
		}
	}
	assert.NotEmpty(t, overrides)
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

func TestSandboxReadDeniesPerOSAndSocketsStayReachable(t *testing.T) {
	lookup := func(k string) string {
		if k == "XDG_RUNTIME_DIR" {
			return filepath.Join(string(filepath.Separator)+"run", "user", "1000")
		}
		return ""
	}
	denies := SandboxReadDenies(lookup)
	for _, want := range []string{"~/.keylatch", "~/.config/keylatch", "~/.local/share/keyrings", "~/.local/share/kwalletd", "~/Library/Keychains", filepath.Join(string(filepath.Separator)+"run", "user", "1000", "bus")} {
		assert.Contains(t, denies, want)
	}
	switch runtime.GOOS {
	case "darwin":
		for _, want := range []string{"/var/db/keylatch/keys", "/private/var/db/keylatch/keys", "/var/db/keylatch/presence", "/var/db/keylatch/users", "/private/var/db/keylatch/users", "/var/db/keylatch/audit", "/etc/keylatch/root.cred"} {
			assert.Contains(t, denies, want)
		}
		assert.NotContains(t, denies, "/var/db/keylatch", "run/ holds the broker socket")
	case "windows":
		assert.Contains(t, denies, `C:\ProgramData\keylatch`)
	default:
		assert.Contains(t, denies, "/var/lib/keylatch")
		assert.Contains(t, denies, "/etc/keylatch/root.cred")
	}
	assert.NotContains(t, denies, "/etc/keylatch", "proxy-ca.pem stays readable")
	for _, sock := range []string{BrokerSocket(lookup), ControlSocket(lookup), SSHAgentSocket(lookup)} {
		assert.False(t, covered(denies, sock), "%s must stay reachable", sock)
	}
	// The macOS layout, whatever the host: the socket is not under any denied entry.
	for _, d := range []string{"/var/db/keylatch/keys", "/var/db/keylatch/presence", "/private/var/db/keylatch/keys"} {
		assert.False(t, strings.HasPrefix("/var/db/keylatch/run/broker.sock", d+"/"))
	}
}
