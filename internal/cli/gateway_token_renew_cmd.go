package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/keylatch/keylatch/internal/gateway"
	"github.com/keylatch/keylatch/internal/gateway/token"
)

// renewHTTPClient talks to the gateway directly: never through an
// HTTP(S)_PROXY from the environment, which would see the token.
var renewHTTPClient = &http.Client{
	Timeout:   30 * time.Second,
	Transport: &http.Transport{Proxy: nil, ResponseHeaderTimeout: 20 * time.Second},
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

func newGatewayTokenRenewCmd() *cobra.Command {
	var (
		file, gatewayURL string
		overlap, within  time.Duration
	)
	cmd := &cobra.Command{
		Use:   "renew",
		Short: "Exchange a renewable token in a file for its successor and rewrite the file",
		Long: `Reads the token in FILE (one line, mode 0600), asks the gateway for its successor
(POST /token/renew), and replaces FILE atomically with the new token. The successor has the
same actor and capabilities and lives as long as the old token did, never past the renewal
deadline set with 'gateway token create --renewable-for'. The old token keeps working for
--overlap (default 5m, at most 15m) so a copy still in use elsewhere can be replaced, and each
token renews only once.

FILE is checked to be writable before the gateway is asked, so a successor is never issued
that cannot be stored. On any failure FILE is left as it was.

Run it from a timer well inside the token lifetime, for example every 20 minutes for a 1h
token, or with --if-expiring-within to renew only near the end.`,
		Example: `  keylatch gateway token renew --file ~/.config/devbox/mint-token
  keylatch gateway token renew --file ~/.config/devbox/mint-token --gateway 10.0.2.2:7878
  keylatch gateway token renew --file ~/.config/devbox/mint-token --if-expiring-within 30m`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			current, err := readSecretFile(file)
			if err != nil {
				return NewUsageError("gateway token renew: %v", err)
			}
			if within > 0 {
				exp, err := token.ExpiryOf(current)
				if err != nil {
					return NewUsageError("gateway token renew: %s: %v", file, err)
				}
				if time.Until(exp) > within {
					fmt.Fprintf(c.OutOrStdout(), "gateway token renew: not yet due (expires %s)\n", exp.UTC().Format(time.RFC3339))
					return nil
				}
			}
			base, err := renewGatewayBase(gatewayURL)
			if err != nil {
				return NewUsageError("gateway token renew: --gateway: %v", err)
			}
			pending, err := prepareSecretFile(file)
			if err != nil {
				return fmt.Errorf("gateway token renew: %v", err)
			}
			reply, err := requestRenewal(c, base, current, overlap)
			if err != nil {
				pending.abort()
				return fmt.Errorf("gateway token renew: %w", err)
			}
			if err := pending.commit([]byte(reply.Token)); err != nil {
				return fmt.Errorf("gateway token renew: the gateway issued a successor (accessor %s) but %v; the old token still works for the overlap: create a new token", shortAccessor(reply.Accessor), err)
			}
			w := c.OutOrStdout()
			fmt.Fprintf(w, "renewed: %s\n", file)
			fmt.Fprintf(w, "id: %s\n", reply.ID)
			fmt.Fprintf(w, "accessor: %s\n", reply.Accessor)
			fmt.Fprintf(w, "expires: %s\n", reply.ExpiresAt)
			fmt.Fprintf(w, "renew_until: %s\n", reply.RenewUntil)
			return nil
		},
	}
	cmd.Flags().StringVar(&file, "file", "", "file holding the token, replaced with its successor (required)")
	cmd.Flags().StringVar(&gatewayURL, "gateway", "", "gateway address, host:port or http://host:port (default: the configured listen address, else 127.0.0.1:7878)")
	cmd.Flags().DurationVar(&overlap, "overlap", token.DefaultRenewOverlap, "how long the old token keeps working, 0 to 15m")
	cmd.Flags().DurationVar(&within, "if-expiring-within", 0, "renew only when the token expires within this long (default: always)")
	_ = cmd.MarkFlagRequired("file")
	return cmd
}

func shortAccessor(a string) string {
	if len(a) > token.MinAccessorPrefix {
		return a[:token.MinAccessorPrefix] + "..."
	}
	return a
}

// renewGatewayBase resolves --gateway, or the configured listen address, to
// an http:// base URL. Only http is spoken: the gateway serves plain HTTP on
// an address the source allowlist guards.
func renewGatewayBase(flag string) (string, error) {
	addr := flag
	if addr == "" {
		if cfg, err := operatorConfig(); err == nil {
			addr = settingsFromConfig(cfg).Listen
		}
	}
	if addr == "" {
		addr = "127.0.0.1:7878"
	}
	if !strings.Contains(addr, "://") {
		addr = "http://" + addr
	}
	u, err := url.Parse(addr)
	if err != nil || u.Scheme != "http" || u.Host == "" || (u.Path != "" && u.Path != "/") || u.User != nil || u.RawQuery != "" {
		return "", fmt.Errorf("%q is not host:port or http://host:port", flag)
	}
	if _, _, err := net.SplitHostPort(u.Host); err != nil {
		return "", fmt.Errorf("%q needs a port", flag)
	}
	return "http://" + u.Host, nil
}

func requestRenewal(c *cobra.Command, base, current string, overlap time.Duration) (gateway.RenewReply, error) {
	secs := int(overlap / time.Second)
	body, _ := json.Marshal(gateway.RenewRequest{OverlapSeconds: &secs})
	req, err := http.NewRequestWithContext(c.Context(), http.MethodPost, base+gateway.RenewPath, bytes.NewReader(body))
	if err != nil {
		return gateway.RenewReply{}, err
	}
	req.Header.Set("Authorization", "Bearer "+current)
	req.Header.Set("Content-Type", "application/json")
	resp, err := renewHTTPClient.Do(req)
	if err != nil {
		return gateway.RenewReply{}, fmt.Errorf("the gateway at %s did not answer: %v", base, err)
	}
	defer resp.Body.Close() //nolint:errcheck // read-only response body
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return gateway.RenewReply{}, err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct{ Error, Message string }
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			return gateway.RenewReply{}, fmt.Errorf("the gateway refused: %s: %s", e.Error, e.Message)
		}
		return gateway.RenewReply{}, fmt.Errorf("the gateway answered %s", resp.Status)
	}
	var reply gateway.RenewReply
	if err := json.Unmarshal(data, &reply); err != nil || strings.Count(reply.Token, ".") != 2 || strings.ContainsAny(reply.Token, " \r\n") {
		return gateway.RenewReply{}, fmt.Errorf("the gateway's answer is not a token")
	}
	return reply, nil
}
