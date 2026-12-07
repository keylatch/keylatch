package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/backend"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/customsecret"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/gateway/approval"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/vault"
	"github.com/spf13/cobra"
)

type secretAddInput struct {
	name                             string
	valueStdin                       bool
	ref                              string
	hosts, paths, methods            []string
	header, query, basic, baseURLEnv string
	replace                          bool
	// injection replaces the header, query and basic flags for a preset rule.
	injection *customsecret.Injection
}

// lookupSecret finds an entry under the lock. Only "not found" means absent;
// any other error (an unreadable or corrupt rules file) aborts the caller
// before it writes anything.
func lookupSecret(tx customsecret.Tx, name string) (customsecret.Secret, bool, error) {
	e, err := tx.Find(name)
	switch {
	case err == nil:
		return e, true, nil
	case errors.Is(err, customsecret.ErrNotFound):
		return customsecret.Secret{}, false, nil
	}
	return customsecret.Secret{}, false, opFailed("read custom secrets: %v", err)
}

// requireHumanAdder refuses unless the person adding a custom secret is at a
// terminal and proves they are the approver with the approver passphrase. An
// agent session, a pipe without a terminal and a missing passphrase all refuse:
// a custom secret decides where a credential may be sent, so only a human
// can create one.
func requireHumanAdder() error {
	if llmcontext.IsLLMSession(llmcontext.DefaultLookup) {
		return NewSecurityBlock("a custom secret cannot be added from an agent session; add it from your own terminal")
	}
	if !interactiveStdin() {
		return NewSecurityBlock("a custom secret can only be added from a terminal: stdin is not a terminal")
	}
	if _, err := approval.LoadApproverKey(approverKeyPath(llmcontext.DefaultLookup)); errors.Is(err, approval.ErrNoApproverKey) {
		return NewSecurityBlock("a custom secret needs the approver passphrase and none is set; set one with: keylatch policy approvals")
	}
	key, err := unlockApprover("connection add --custom", "KL-4124", "KL-4125")
	if err != nil {
		return err
	}
	clear(key)
	return nil
}

// runSecretAdd adds or replaces a custom secret, live at once.
func runSecretAdd(c *cobra.Command, in secretAddInput) error {
	if in.valueStdin && in.ref != "" || (!in.replace && !in.valueStdin && in.ref == "") {
		return NewUsageError("exactly one of --value-stdin or --ref is required (with --replace, neither keeps the stored value)")
	}
	var (
		injection customsecret.Injection
		err       error
	)
	if in.injection != nil {
		injection = *in.injection
	} else if injection, err = injectionFromFlags(in.header, in.query, in.basic); err != nil {
		return err
	}
	sec := customsecret.Secret{
		Name: in.name, Hosts: in.hosts, Paths: in.paths, Methods: in.methods,
		Injection: injection, BaseURLEnv: in.baseURLEnv, CreatedAt: time.Now().UTC(),
	}
	if err := sec.Normalize(); err != nil {
		return NewUsageError("%v", err)
	}
	haveValue := in.valueStdin || in.ref != ""

	// Only a human at a terminal gets as far as reading a value from stdin.
	if err := requireHumanAdder(); err != nil {
		return err
	}

	var value []byte
	switch {
	case !haveValue:
	case in.ref != "":
		scheme, refErr := customsecret.RefSchemeOf(in.ref)
		if refErr != nil {
			// The cause is not shown: a secret passed by mistake must not reach stderr.
			return NewUsageError("--ref must be an op://, aws-sm:// or hashivault:// reference (secret values are never accepted as arguments)")
		}
		sec.RefScheme = scheme
		value = []byte(strings.TrimSpace(in.ref))
	default:
		value, err = readCustomSecretValue(c)
		if err != nil {
			return withExitCode(exitcode.UserError, fmt.Errorf("[keylatch] error: %w", err))
		}
		if err := customsecret.ValidateValue(value); err != nil {
			return NewUsageError("%v", err)
		}
	}
	defer clear(value)

	// Refuse before storing anything: an unaudited write would not be recorded.
	al, auditCleanup, err := requireAuditLogger("connection add --custom")
	if err != nil {
		return err
	}
	defer auditCleanup()
	st := secretStore{ctx: audit.WithEmitter(c.Context(), audit.AsEmitter(al)), cfg: loadCLIConfig(c), env: llmcontext.DefaultLookup}
	file := paths.CustomSecrets(llmcontext.DefaultLookup)

	return customsecret.WithLock(file, func(tx customsecret.Tx) error {
		existing, exists, err := lookupSecret(tx, sec.Name)
		if err != nil {
			return err
		}
		switch {
		case in.replace && !exists:
			return NewUsageError("custom secret %q does not exist; add it without --replace", sec.Name)
		case !in.replace && exists:
			return NewUsageError("custom secret %q already exists; use --replace to change it or remove it with: keylatch connection remove %s", sec.Name, sec.Name)
		case !in.replace:
			if err := customsecret.Check(sec.Name); err != nil {
				return NewUsageError("%v", err)
			}
		}
		if !haveValue {
			sec.RefScheme = existing.RefScheme
		}
		return applySecret(c, st, tx, sec, in.replace, value)
	})
}

// secretStore writes secret material through the audited vault layer.
type secretStore struct {
	ctx context.Context
	cfg config.Config
	env llmcontext.Lookup
}

func (s secretStore) set(path string, value []byte) error {
	return vault.Set(s.ctx, path, value, backend.Meta{Path: path, Backend: s.cfg.Backend, Version: 1}, s.cfg, s.env)
}

func (s secretStore) delete(path string) error {
	if err := vault.Delete(s.ctx, path, s.cfg, s.env); err != nil && !errors.Is(err, backend.ErrNotFound) {
		return err
	}
	return nil
}

func opFailed(format string, args ...any) error {
	return withExitCode(exitcode.OperationFailed, fmt.Errorf("[keylatch] error: "+format, args...))
}

// applySecret makes the change live.
func applySecret(c *cobra.Command, st secretStore, tx customsecret.Tx, sec customsecret.Secret, replace bool, value []byte) error {
	valuePath := customsecret.ValuePath(sec.Name)
	// The value is written before the rules so a failure never leaves rules without a value.
	if value != nil {
		if err := st.set(valuePath, value); err != nil {
			return opFailed("store value: %v", err)
		}
	}
	if replace {
		if err := tx.Replace(sec); err != nil {
			return opFailed("save rule: %v", err)
		}
		fmt.Fprintf(c.OutOrStdout(), "[keylatch] custom secret replaced: %s -> %s (%s, %s)\n", sec.Name, sec.Hosts[0], sec.Kind(), sec.Source())
		fmt.Fprintln(c.OutOrStdout(), "  restart the gateway to serve the new rules")
		return nil
	}
	if err := tx.Add(sec); err != nil {
		// Under the lock no entry existed, so the value just written belongs to this call.
		if delErr := st.delete(valuePath); delErr != nil {
			return opFailed("save rule: %v (stored value could not be removed: %v)", err, delErr)
		}
		return opFailed("save rule: %v", err)
	}
	fmt.Fprintf(c.OutOrStdout(), "[keylatch] custom secret added: %s -> %s (%s, %s)\n", sec.Name, sec.Hosts[0], sec.Kind(), sec.Source())
	fmt.Fprintf(c.OutOrStdout(), "  gateway path: /sdk/%s/v1/<path>  (restart the gateway to serve it)\n", sec.Name)
	return nil
}
