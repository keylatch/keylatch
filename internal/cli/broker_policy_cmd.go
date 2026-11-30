package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/keylatch/keylatch/internal/policy/connpolicy"
)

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

// brokerPolicyBundle reads the broker's signed policy files by name
// (policy.json and policy.d/<file>).
func brokerPolicyBundle(lookup llmcontext.Lookup, op string) (map[string][]byte, error) {
	bc, err := brokerClient(lookup)
	if err != nil {
		return nil, err
	}
	resp, err := bc.Call(brokerapi.Request{Op: brokerapi.OpPolicyExport})
	if err != nil {
		return nil, withExitCodeOperation(op, err)
	}
	if !resp.OK {
		return nil, brokerFailure(op, resp)
	}
	if resp.Bundle == nil {
		return nil, withExitCodeOperation(op, errors.New("the broker returned no policy"))
	}
	return resp.Bundle.Files, nil
}
