package cli

import (
	"context"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/gateway"
	"github.com/keylatch/keylatch/internal/gateway/token"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/presence"
	"github.com/keylatch/keylatch/internal/vmtunnel"
)

// vmGateway is what setting up a VM needs from the gateway on this computer.
type vmGateway interface {
	// Ready fails while the audit log cannot record a change, which is the
	// case when the vault key is sealed.
	Ready() error
	Running() bool
	ListenerUp(port int) bool
	FreePort() (int, error)
	// ListenerMatches reports whether the gateway's settings give this VM its
	// own listener, with exactly the VM's repositories and no other.
	ListenerMatches(g vmtunnel.Guest) bool
	// Apply gives the VM its listener, after the person approved it.
	Apply(ctx context.Context, g vmtunnel.Guest) error
	CAPEM() ([]byte, error)
	// MintToken makes a token that lives an hour unused and thirty days in
	// all, after the person approved it.
	MintToken(ctx context.Context, actor, summary string, repos []string) (jwt, id string, err error)
	Revoke(id string) error
	RevokeOthers(actor, keep string) error
}

const vmAccessWindow = 30 * 24 * time.Hour

type realVMGateway struct{ lookup llmcontext.Lookup }

func (realVMGateway) Ready() error { return requireAuditReady("setup vm") }

func (g realVMGateway) Running() bool {
	_, ok := gateway.IsRunning(paths.GatewayPID(g.lookup))
	return ok
}

func (realVMGateway) ListenerUp(port int) bool {
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func (realVMGateway) FreePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer func() { _ = l.Close() }()
	return l.Addr().(*net.TCPAddr).Port, nil
}

func (realVMGateway) ListenerMatches(g vmtunnel.Guest) bool {
	cfg, err := operatorConfig()
	if err != nil {
		return false
	}
	next, err := applyToConfig(cfg, vmListenerFile(cfg, g))
	if err != nil {
		return false
	}
	return len(settingsDiff(managedLines(cfg), managedLines(next))) == 0
}

func (g realVMGateway) Apply(ctx context.Context, guest vmtunnel.Guest) error {
	cfg, path, err := operatorConfigForEdit()
	if err != nil {
		return NewPolicyDeny("setup vm: the operator config cannot be read: %s", terminalSafe(err.Error()))
	}
	next, err := applyToConfig(cfg, vmListenerFile(cfg, guest))
	if err != nil {
		return NewUsageError("setup vm: %s", terminalSafe(err.Error()))
	}
	diff := settingsDiff(managedLines(cfg), managedLines(next))
	if len(diff) == 0 {
		return nil
	}
	fields := changedSettings(diff)
	if err := authorizeGatewayApply(ctx, "setup vm "+guest.Name, diff, fields); err != nil {
		return err
	}
	class, err := writeGatewayApply(io.Discard, path, cfg, next, len(diff), false)
	if rerr := recordGatewayApplyResult(ctx, fields, class, err); rerr != nil {
		if err == nil {
			return unrecordedChange("the gateway settings were changed", rerr)
		}
		logRecordLoss("policy.change", rerr)
	}
	if err == nil {
		restartLaunchdGateway()
	}
	return err
}

// restartLaunchdGateway restarts the gateway's LaunchAgent, when there is
// one, so it serves the new listener.
func restartLaunchdGateway() {
	if _, err := launchctlRunFunc("list", gatewayLaunchdLabel); err == nil {
		_, _ = launchctlRunFunc("kickstart", "-k", fmt.Sprintf("gui/%d/%s", os.Getuid(), gatewayLaunchdLabel))
	}
}

func (realVMGateway) CAPEM() ([]byte, error) {
	ca, ok := currentProxyCA()
	if !ok {
		return nil, fmt.Errorf("the gateway has no certificate authority yet")
	}
	return []byte(ca.PEM), nil
}

func (g realVMGateway) MintToken(ctx context.Context, actor, summary string, repos []string) (string, string, error) {
	caller := callerkind.Local(g.lookup, interactiveStdin()).Kind
	if caller == callerkind.Agent {
		return "", "", NewSecurityBlock("an agent session cannot make a token for a VM")
	}
	proof, err := requirePresence(ctx, presence.ActionGatewayToken, "%s", summary)
	if err != nil {
		return "", "", err
	}
	if !proof.Covers(presence.ActionGatewayToken, summary) {
		return "", "", NewSecurityBlock("the approval does not cover this token")
	}
	key, err := LoadGatewaySigningKey(g.lookup, false)
	if err != nil {
		return "", "", fmt.Errorf("read signing key: %w", err)
	}
	defer clear(key)
	jwt, t, err := token.Mint(token.TokenSpec{
		Actor:        actor,
		Capabilities: []string{token.ProxyRepositoryCapability},
		Repositories: repos,
		Approval:     proof.Method,
		TTL:          token.MaxTTL,
		Caller:       caller,
		StorePath:    paths.GatewayTokens(g.lookup),
		SigningKey:   key,
		RenewUntil:   time.Now().Add(vmAccessWindow),
	})
	if err != nil {
		return "", "", err
	}
	return jwt, t.ID, nil
}

func (g realVMGateway) Revoke(id string) error {
	key, err := LoadGatewaySigningKey(g.lookup, false)
	if err != nil {
		return err
	}
	defer clear(key)
	return token.Revoke(id, paths.GatewayTokens(g.lookup), key)
}

// RevokeOthers revokes the actor's other tokens, so a VM that is set up again
// leaves no earlier token alive.
func (g realVMGateway) RevokeOthers(actor, keep string) error {
	toks, err := token.Find(actor, paths.GatewayTokens(g.lookup))
	if err != nil {
		return nil //nolint:nilerr // no other token is the usual case
	}
	for _, t := range toks {
		if t.ID != keep {
			if err := g.Revoke(t.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

// vmListenerFile is the gateway desired state with the VM's own listener:
// loopback only, one per VM, limited to the VM's repositories.
func vmListenerFile(cfg config.Config, g vmtunnel.Guest) gatewayApplyFile {
	f := exportApplyFile(cfg)
	if f.Connections == nil {
		f.Connections = map[string]applyConnection{}
	}
	ac := f.Connections[githubConnection]
	listen := net.JoinHostPort("127.0.0.1", strconv.Itoa(g.HostPort))
	ac.Proxies = slices.DeleteFunc(slices.Clone(ac.Proxies), func(p applyProxy) bool { return p.Listen == listen })
	byOwner := map[string][]string{}
	for _, r := range g.Repositories {
		o, _, _ := strings.Cut(r, "/")
		byOwner[o] = append(byOwner[o], r)
	}
	p := applyProxy{Listen: listen, Host: "github.com", RepositoryTokensOnly: true}
	for _, o := range slices.Sorted(maps.Keys(byOwner)) {
		p.Installations = append(p.Installations, applyInstallation{Owner: o, Repositories: byOwner[o]})
	}
	ac.Proxies = append(ac.Proxies, p)
	f.Connections[githubConnection] = ac
	return f
}

func vmSSHPath() (string, error) {
	p, err := exec.LookPath("ssh")
	if err != nil {
		return "", err
	}
	return filepath.Abs(p)
}
