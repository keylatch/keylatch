package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/paths"
	"github.com/keylatch/keylatch/internal/policy/connpolicy"
)

// brokerPolicyImport sends a directory of connection policy documents, with the
// current policy.json, to the daemon. The daemon signs what it accepts after
// the human approves; the files in the user's own directories are not policy.
func brokerPolicyImport(c *cobra.Command, env llmcontext.Lookup, dir string) error {
	if raw, err := os.ReadFile(filepath.Join(dir, policyBundleFile)); err == nil {
		return brokerBundleImport(c, env, raw)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return NewUsageError("policy import: %v", err)
	}
	files := map[string][]byte{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return NewUsageError("policy import: %v", err)
		}
		if e.Name() == "policy.json" {
			files["policy.json"] = b
		} else {
			files["policy.d/"+e.Name()] = b
		}
	}
	if len(files) == 0 {
		return NewUsageError("policy import: no *.json files in %q", dir)
	}
	if _, ok := files["policy.json"]; !ok {
		b, err := os.ReadFile(paths.Policy(env))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return NewUsageError("policy import: %v", err)
		}
		if err != nil {
			b = []byte(`{"default_deny":true}`)
		}
		files["policy.json"] = b
	}
	return brokerPolicyAccept(c, env, files)
}

// brokerPolicyImportDocs sends connection policy documents compiled from a
// one-file policy, with the current policy.json.
func brokerPolicyImportDocs(c *cobra.Command, env llmcontext.Lookup, docs map[string]connpolicy.Document) error {
	files := map[string][]byte{}
	for conn, d := range docs {
		b, err := connpolicy.Marshal(d)
		if err != nil {
			return NewUsageError("policy import: %v; nothing was changed", err)
		}
		files["policy.d/"+connpolicy.FileName(conn)] = b
	}
	b, err := os.ReadFile(paths.Policy(env))
	if errors.Is(err, fs.ErrNotExist) {
		b, err = []byte(`{"default_deny":true}`), nil
	}
	if err != nil {
		return NewUsageError("policy import: %v", err)
	}
	files["policy.json"] = b
	return brokerPolicyAccept(c, env, files)
}

func brokerPolicyAccept(c *cobra.Command, lookup llmcontext.Lookup, files map[string][]byte) error {
	state, err := brokerAcceptFiles(lookup, "policy import", files, "")
	if err != nil {
		return err
	}
	fmt.Fprintf(c.OutOrStdout(), "policy import: %d file(s) accepted by the broker (policy %s)\n", len(files), state)
	return nil
}

// brokerAcceptFiles sends policy files to the daemon, which signs them after
// the human approves, and returns the state of the policy it then holds. A
// non-empty base is the brokerapi.PolicyBase of the policy the files were made
// from; the daemon refuses them when the policy in force has changed since.
func brokerAcceptFiles(lookup llmcontext.Lookup, op string, files map[string][]byte, base string) (string, error) {
	bc, err := brokerClient(lookup)
	if err != nil {
		return "", err
	}
	resp, err := brokerPrivileged(bc, op, brokerapi.Request{Op: brokerapi.OpPolicyAccept, Files: files, Base: base})
	if err != nil {
		return "", err
	}
	if resp.Policy != nil {
		return resp.Policy.State, nil
	}
	return "unknown", nil
}

// brokerSetDocument reads the broker's signed policy, lets edit change the
// document of connection, and sends the result back for the human to approve.
func brokerSetDocument(c *cobra.Command, lookup llmcontext.Lookup, change, connection string, edit func(map[string]connpolicy.Document) (connpolicy.Document, error)) error {
	bc, err := brokerClient(lookup)
	if err != nil {
		return err
	}
	resp, err := bc.Call(brokerapi.Request{Op: brokerapi.OpPolicyExport})
	if err != nil {
		return withExitCodeOperation("policy "+change, err)
	}
	if !resp.OK {
		return brokerFailure("policy "+change, resp)
	}
	if resp.Bundle == nil {
		return withExitCodeOperation("policy "+change, errors.New("the broker returned no policy"))
	}
	files := map[string][]byte{}
	docs := map[string]connpolicy.Document{}
	names := map[string]string{}
	for name, body := range resp.Bundle.Files {
		files[name] = body
		if !strings.HasPrefix(name, "policy.d/") {
			continue
		}
		d, err := connpolicy.Parse(body)
		if err != nil {
			return withExitCodeOperation("policy "+change, fmt.Errorf("%s: %w", name, err))
		}
		docs[d.Connection] = d
		names[d.Connection] = name
	}
	doc, err := edit(docs)
	if err != nil {
		return err
	}
	body, err := connpolicy.Marshal(doc)
	if err != nil {
		return NewUsageError("policy %s: %v", change, err)
	}
	name := names[connection]
	if name == "" {
		name = "policy.d/" + connpolicy.FileName(connection)
	}
	files[name] = body
	_, err = brokerAcceptFiles(lookup, "policy "+change, files, brokerapi.PolicyBase(resp.Bundle.Files))
	return err
}

// policyBundleFile holds the signed bundle `policy export` writes next to the
// documents. `policy import` of a directory that has one sends the bundle, and
// the daemon signs it again under its own key after a presence proof.
const policyBundleFile = "policy.bundle"

func brokerBundleImport(c *cobra.Command, env llmcontext.Lookup, raw []byte) error {
	var bundle brokerapi.Bundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return NewUsageError("policy import: %s is not a policy bundle: %v", policyBundleFile, err)
	}
	bc, err := brokerClient(env)
	if err != nil {
		return err
	}
	if _, err := brokerPrivileged(bc, "policy import", brokerapi.Request{Op: brokerapi.OpPolicyImport, Bundle: &bundle}); err != nil {
		return err
	}
	fmt.Fprintf(c.OutOrStdout(), "policy import: bundle of %d file(s) from key %s accepted and signed again by this broker\n", len(bundle.Files), bundle.KeyID)
	return nil
}

// brokerPolicyExport writes the broker's signed policy documents to dir.
func brokerPolicyExport(c *cobra.Command, env llmcontext.Lookup, dir string, force bool) error {
	bc, err := brokerClient(env)
	if err != nil {
		return err
	}
	resp, err := bc.Call(brokerapi.Request{Op: brokerapi.OpPolicyExport})
	if err != nil {
		return withExitCodeOperation("policy export", err)
	}
	if !resp.OK {
		return brokerFailure("policy export", resp)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("policy export: %w", err)
	}
	n := 0
	if resp.Bundle == nil {
		return withExitCodeOperation("policy export", errors.New("the broker returned no policy"))
	}
	for name, body := range resp.Bundle.Files {
		dst := filepath.Join(dir, filepath.Base(name))
		if _, err := os.Stat(dst); err == nil && !force {
			return NewUsageError("policy export: %s exists; use --force to overwrite", dst)
		}
		if err := os.WriteFile(dst, body, 0o600); err != nil {
			return fmt.Errorf("policy export: %w", err)
		}
		n++
	}
	raw, err := json.Marshal(resp.Bundle)
	if err != nil {
		return withExitCodeOperation("policy export", err)
	}
	bundlePath := filepath.Join(dir, policyBundleFile)
	if _, err := os.Stat(bundlePath); err == nil && !force {
		return NewUsageError("policy export: %s exists; use --force to overwrite", bundlePath)
	}
	if err := os.WriteFile(bundlePath, raw, 0o600); err != nil {
		return fmt.Errorf("policy export: %w", err)
	}
	fmt.Fprintf(c.OutOrStdout(), "policy export: %d file(s) and the signed bundle written to %s\n", n, dir)
	return nil
}

// brokerAuditHead prints the head of the daemon's audit chain.
func brokerAuditHead(c *cobra.Command, env llmcontext.Lookup) error {
	bc, err := brokerClient(env)
	if err != nil {
		return err
	}
	resp, err := bc.Call(brokerapi.Request{Op: brokerapi.OpAuditHead})
	if err != nil {
		return withExitCodeOperation("audit head", err)
	}
	if !resp.OK {
		return brokerFailure("audit head", resp)
	}
	if resp.Head == nil {
		return withExitCodeOperation("audit head", errors.New("the broker returned no head"))
	}
	if asJSON, _ := c.Flags().GetBool("json"); asJSON {
		return json.NewEncoder(c.OutOrStdout()).Encode(resp.Head)
	}
	fmt.Fprintf(c.OutOrStdout(), "seq: %d\nhash: %s\n", resp.Head.Events, resp.Head.Hash)
	return nil
}
