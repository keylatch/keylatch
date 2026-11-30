package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"

	"github.com/keylatch/keylatch/internal/llmcontext"
	"github.com/spf13/cobra"
)

// proxyCAInfo is the proxy certificate authority guests trust for the GitHub
// proxy: its certificate (never the key) and the fingerprint to compare it by.
// It is empty when no proxy listener is configured, so asking never creates one.
type proxyCAInfo struct {
	PEM    string
	SHA256 string
}

func currentProxyCA() (proxyCAInfo, bool) {
	cfg, err := operatorConfig()
	if err != nil {
		return proxyCAInfo{}, false
	}
	hosts := configuredProxyHosts(cfg)
	if len(hosts) == 0 {
		return proxyCAInfo{}, false
	}
	ca, err := loadProxyCA(llmcontext.DefaultLookup, hosts)
	if err != nil {
		return proxyCAInfo{}, false
	}
	block, _ := pem.Decode(ca.CertPEM())
	if block == nil {
		return proxyCAInfo{}, false
	}
	sum := sha256.Sum256(block.Bytes)
	return proxyCAInfo{PEM: string(ca.CertPEM()), SHA256: hex.EncodeToString(sum[:])}, true
}

// printGatewayStatus runs the status handler and adds what `gateway apply -f`
// takes (the effective settings, under "config" with --json) and the proxy CA.
func printGatewayStatus(c *cobra.Command, run func(*cobra.Command, []string) error, args []string) error {
	asJSON, _ := c.Flags().GetBool("json")
	if !asJSON {
		if err := run(c, args); err != nil {
			return err
		}
		if ca, ok := currentProxyCA(); ok {
			fmt.Fprintf(c.OutOrStdout(), "proxy CA sha256: %s (the certificate is in 'keylatch gateway status --json')\n", ca.SHA256)
		}
		return nil
	}
	out := c.OutOrStdout()
	var buf bytes.Buffer
	c.SetOut(&buf)
	err := run(c, args)
	c.SetOut(out)
	if err != nil {
		return err
	}
	doc := map[string]any{}
	if json.Unmarshal(buf.Bytes(), &doc) != nil {
		_, werr := out.Write(buf.Bytes())
		return werr
	}
	if cfg, cerr := operatorConfig(); cerr == nil {
		doc["config"] = exportApplyFile(cfg)
	}
	if ca, ok := currentProxyCA(); ok {
		doc["proxy_ca_pem"], doc["proxy_ca_sha256"] = ca.PEM, ca.SHA256
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	_, err = out.Write(append(b, '\n'))
	return err
}
