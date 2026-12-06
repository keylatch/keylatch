// Package control is the transport between the keylatch thin client and the
// keylatchd control socket. The client holds no key material: it sends a
// request and the daemon, which owns the vault, signing keys and policy,
// decides what the caller may have.
package control

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/keylatch/keylatch/internal/brokerapi"
	"github.com/keylatch/keylatch/internal/callerkind"
	"github.com/keylatch/keylatch/internal/contained"
	"github.com/keylatch/keylatch/internal/exitcode"
	"github.com/keylatch/keylatch/internal/runner"
	"github.com/keylatch/keylatch/internal/version"
)

// CodeVersionSkew answers a request from a client this server does not accept.
const CodeVersionSkew = brokerapi.CodeVersionSkew

// stampVersion marks a request with the client's protocol and product version.
func stampVersion(req *Request) {
	req.Proto, req.ClientVersion = brokerapi.ProtocolVersion, version.Version
}

// productVersion is the version this process answers with as a server. Tests
// replace it to stand in for a server of another version.
var productVersion = func() string { return version.Version }

// versionCheck answers a request from a client the server does not accept, and
// reports false when the request may go on. The reply carries the sentence the
// CLI shows, so a client that only prints the reply still says what to do; the
// system broker is the server that has an Extension.
func versionCheck(req Request, broker bool) (Response, bool) {
	skew, ok := brokerapi.Accepts(productVersion(), req.ClientVersion, req.Proto)
	if ok {
		return Response{}, false
	}
	target := brokerapi.TargetDaemon
	if broker {
		target = brokerapi.TargetBroker
	}
	return Response{
		Code: CodeVersionSkew, ExitCode: exitcode.UserError, Skew: &skew,
		Error: skew.Err(target).Error(),
	}, true
}

// skewErr turns a skew reply into the error the CLI shows. An older server
// that does not know the version fields refuses them as an unknown field,
// which is skew too. It returns nil for any other reply.
func (c *Client) skewErr(code, message string, skew *brokerapi.Skew) error {
	target := brokerapi.TargetDaemon
	if c.broker {
		target = brokerapi.TargetBroker
	}
	switch {
	case code == CodeVersionSkew && skew != nil:
		return skew.Err(target)
	case code == CodeBadRequest && brokerapi.OldServerSkew(message):
		return brokerapi.Skew{ClientVersion: version.Version, ClientProto: brokerapi.ProtocolVersion}.Err(target)
	}
	return nil
}

// checkReply is skewErr for a reply from the per-user daemon, which also
// catches a daemon that predates versioning: every reply of a current server
// names the server's version, so a release CLI that gets a reply without one is
// talking to an older daemon, however that daemon answered.
func (c *Client) checkReply(resp Response) error {
	if err := c.skewErr(resp.Code, resp.Error, resp.Skew); err != nil {
		return err
	}
	if !c.broker && resp.ServerVersion == "" && resp.ServerProto == 0 && !brokerapi.IsDev(version.Version) {
		return brokerapi.Skew{ClientVersion: version.Version, ClientProto: brokerapi.ProtocolVersion}.Err(brokerapi.TargetDaemon)
	}
	return nil
}

// Kind classifies the process on the other end of the socket.
type Kind = callerkind.Kind

const (
	KindHuman Kind = callerkind.Human
	KindAgent Kind = callerkind.Agent
	KindHost  Kind = callerkind.Host
)

// Op names a socket operation.
type Op string

const (
	// OpExec runs a daemon-served verb and returns its output.
	OpExec Op = "exec"
	// OpRunSession issues a scoped session for a child the client starts.
	OpRunSession Op = "run_session"
	// OpGateway turns the connection into a byte stream to the gateway.
	OpGateway Op = "gateway"
	// OpProxy turns the connection into a client connection of a placeholder
	// session's proxy.
	OpProxy Op = "proxy"
	// OpEndSession revokes a placeholder session.
	OpEndSession Op = "end_session"
	// OpRenewSession extends the lease of a placeholder or adapter session
	// while the run that holds it is alive. It needs the session's lease key. A session whose client stops
	// renewing ends when its lease runs out.
	OpRenewSession Op = "renew_session"
	// OpCredential asks for the placeholder a git credential helper returns.
	OpCredential Op = "credential"
	// OpRunExit reports how a run the client started ended.
	OpRunExit Op = "run_exit"
	// OpContained runs a command in a Keylatch sandbox the daemon starts, with
	// the real value in its environment. The connection stays open for the
	// run: output frames come back, stdin, resize and signal frames go out.
	OpContained Op = "contained"
)

// pingOp asks whether the daemon is serving; its reply is the proof. It is not
// one of the Op constants because the broker's table of operations is not
// extended by it: it decides, reads and records nothing.
const pingOp = "ping"

// Request is one client message.
type Request struct {
	Op Op `json:"op"`
	// Proto and ClientVersion are the wire protocol revision and product
	// version of the client.
	Proto         int    `json:"proto,omitempty"`
	ClientVersion string `json:"client_version,omitempty"`
	// Global holds the flags that precede the verb.
	Global []string `json:"global,omitempty"`
	Verb   string   `json:"verb,omitempty"`
	Args   []string `json:"args,omitempty"`
	// Signals are the agent signals the client saw in its own environment.
	// They can only make the daemon stricter.
	Signals []string `json:"signals,omitempty"`
	// Ticket is the raw session ticket from the client's environment.
	Ticket string `json:"ticket,omitempty"`
	// Proxy names the placeholder session an OpProxy or OpEndSession request
	// addresses.
	Proxy      string             `json:"proxy,omitempty"`
	Run        *RunRequest        `json:"run,omitempty"`
	Credential *CredentialRequest `json:"credential,omitempty"`
	// RunID names the decided run an OpGateway, OpProxy or OpRunExit request
	// belongs to, and Exit is the status OpRunExit reports.
	RunID string `json:"run_id,omitempty"`
	Exit  int    `json:"exit,omitempty"`
	// LeaseKey is the secret an OpRenewSession request proves it may renew the
	// session with; the daemon returns it as Session.LeaseKey.
	LeaseKey string `json:"lease_key,omitempty"`
}

// Chunk carries client input to an executing verb or contained run: stdin
// bytes, the end of stdin, a terminal resize or a signal to deliver.
type Chunk struct {
	Data   []byte             `json:"data,omitempty"`
	EOF    bool               `json:"eof,omitempty"`
	Resize *contained.Winsize `json:"resize,omitempty"`
	Signal int                `json:"signal,omitempty"`
}

// CredentialRequest is what a git credential helper knows about the request
// git is making.
type CredentialRequest struct {
	Protocol string `json:"protocol"`
	Host     string `json:"host"`
}

// Credential is a username and the placeholder that stands for its password.
type Credential struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// KeyPolicyRequest lists, allows or revokes key operations.
type KeyPolicyRequest struct {
	Action       string   `json:"action"`
	Connection   string   `json:"connection,omitempty"`
	Field        string   `json:"field,omitempty"`
	Secret       string   `json:"secret,omitempty"`
	Operations   []string `json:"operations,omitempty"`
	Algorithms   []string `json:"algorithms,omitempty"`
	HostKeys     []string `json:"host_keys,omitempty"`
	AgentDecrypt bool     `json:"agent_decrypt,omitempty"`
	SSHAgent     bool     `json:"ssh_agent,omitempty"`
	// PresenceDigest is the proof the CLI obtained from the human before it
	// asked to add or widen an entry; the daemon refuses an allow without one.
	PresenceDigest string `json:"presence_digest,omitempty"`
}

// KeyRequest names a key operation. The daemon reads the key; the reply
// carries only the result.
type KeyRequest struct {
	Action     string `json:"action"`
	Connection string `json:"connection"`
	Field      string `json:"field,omitempty"`
	Alg        string `json:"alg,omitempty"`
	Input      []byte `json:"input,omitempty"`
	Signature  []byte `json:"signature,omitempty"`
	AAD        []byte `json:"aad,omitempty"`
	KeyID      string `json:"kid,omitempty"`
}

// RunRequest describes a command to run under a connection.
type RunRequest struct {
	Connection string `json:"connection"`
	// Runtime is the runtime mode asked for: gateway, placeholder, adapter or
	// contained. Empty lets the daemon select one for the connection.
	Runtime string   `json:"runtime,omitempty"`
	Command []string `json:"command"`
	CWD     string   `json:"cwd,omitempty"`
	// UpstreamProxy is the proxy the caller's own environment names. A
	// placeholder session sends its upstream traffic through it.
	UpstreamProxy string `json:"upstream_proxy,omitempty"`
	// Repository and Permissions scope a minted credential: owner/name and
	// name=level pairs. Empty values select what the connection's policy allows.
	Repository  string   `json:"repository,omitempty"`
	Permissions []string `json:"permissions,omitempty"`
	// Target, DBUser and Database select the database of an adapter session:
	// host:port the template's adapter hosts must cover, the role the adapter
	// authenticates as, and the database used when the client names none.
	Target   string `json:"target,omitempty"`
	DBUser   string `json:"db_user,omitempty"`
	Database string `json:"database,omitempty"`
	// TTY asks for a pseudo-terminal of this size (contained runtime).
	TTY *contained.Winsize `json:"tty,omitempty"`
	// Env lists NAME=VALUE pairs the client offers a contained child. The
	// daemon forwards terminal settings and names the caller chose, never
	// Keylatch configuration, the proxy or the PATH.
	Env []string `json:"env,omitempty"`
}

// Session is what the daemon returns for an accepted run request.
type Session struct {
	Runtime    string            `json:"runtime"`
	Env        runner.SessionEnv `json:"env"`
	TTLSeconds int               `json:"ttl_seconds"`
	// ProxyID, CAPEM and CAVars are set for placeholder sessions: the proxy
	// session to relay to, the session CA certificate, and the variables that
	// must point at a bundle containing it.
	ProxyID string `json:"proxy_id,omitempty"`
	// RunID identifies the decision; the client echoes it on the traffic it
	// relays and when the child exits.
	RunID  string   `json:"run_id,omitempty"`
	CAPEM  string   `json:"ca_pem,omitempty"`
	CAVars []string `json:"ca_vars,omitempty"`
	// LeaseSeconds is how long the session lives without a renewal. The
	// client renews it with OpRenewSession well inside that span for as long
	// as the child runs; zero means the session has a fixed lifetime of
	// TTLSeconds.
	LeaseSeconds int `json:"lease_seconds,omitempty"`
	// LeaseKey is the secret that renews the session. The client keeps it to
	// itself and never puts it in the child's environment, so a child that
	// outlives its client cannot keep the session alive.
	LeaseKey string `json:"lease_key,omitempty"`
	// CredentialEndpoint asks the client to serve a loopback token endpoint
	// to the child for SDKs that discover credentials through one. The
	// endpoint serves the placeholder of Field, never a real value.
	CredentialEndpoint *CredentialEndpoint `json:"credential_endpoint,omitempty"`
}

// Credential endpoint protocols.
const (
	// EndpointGCEMetadata is the Compute Engine metadata server protocol that
	// Google client libraries fall back to.
	EndpointGCEMetadata = "gce_metadata"
	// EndpointAppServiceIdentity is the App Service managed identity protocol
	// that Azure SDKs read from IDENTITY_ENDPOINT and IDENTITY_HEADER.
	EndpointAppServiceIdentity = "app_service_identity"
)

// CredentialEndpoint describes the loopback token endpoint of a session.
type CredentialEndpoint struct {
	// Protocol is EndpointGCEMetadata or EndpointAppServiceIdentity.
	Protocol string `json:"protocol"`
	// Field is the session field whose placeholder the endpoint serves.
	Field string `json:"field"`
	// Token is the placeholder of Field. The endpoint hands it out as the
	// access token; the session proxy swaps in the real value at egress.
	Token string `json:"token"`
	// Account is the service account e-mail the GCP endpoint reports.
	Account string `json:"account,omitempty"`
	// Scopes are the OAuth scopes the GCP endpoint reports and accepts.
	Scopes []string `json:"scopes,omitempty"`
	// Resource is the one Azure resource the identity endpoint serves.
	Resource string `json:"resource,omitempty"`
}

// Response is one daemon message.
type Response struct {
	OK       bool     `json:"ok"`
	Kind     Kind     `json:"kind,omitempty"`
	ExitCode int      `json:"exit_code,omitempty"`
	Stdout   []byte   `json:"stdout,omitempty"`
	Stderr   []byte   `json:"stderr,omitempty"`
	Code     string   `json:"code,omitempty"`
	Error    string   `json:"error,omitempty"`
	Session  *Session `json:"session,omitempty"`
	// Credential answers OpCredential; nil means the daemon has none to offer.
	Credential *Credential `json:"credential,omitempty"`
	// More marks an intermediate frame that only carries Stdout or Stderr of a
	// running verb; the reply ends with the first frame without it.
	More bool `json:"more,omitempty"`
	// Skew accompanies CodeVersionSkew.
	Skew *brokerapi.Skew `json:"skew,omitempty"`
	// ServerVersion and ServerProto name the server that sent the reply. Every
	// reply carries them, so a client can tell a daemon that predates them.
	ServerVersion string `json:"server_version,omitempty"`
	ServerProto   int    `json:"server_proto,omitempty"`
}

// maxFrame bounds one frame. Streams are cut into chunkSize pieces, far below
// it, so a slow reader backpressures the writer instead of growing a buffer.
const (
	maxFrame  = 1 << 20
	chunkSize = 32 << 10
)

var errFrameTooLarge = errors.New("control: frame too large")

func writeFrame(w io.Writer, v any) error {
	if r, ok := v.(Response); ok {
		r.ServerVersion, r.ServerProto = productVersion(), brokerapi.ProtocolVersion
		v = r
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

func readLine(r *bufio.Reader, limit int) ([]byte, error) {
	var line []byte
	for {
		chunk, isPrefix, err := r.ReadLine()
		if err != nil {
			return nil, err
		}
		line = append(line, chunk...)
		if len(line) > limit {
			return nil, errFrameTooLarge
		}
		if !isPrefix {
			return line, nil
		}
	}
}

func readFrame(r *bufio.Reader, v any, limit int) error {
	line, err := readLine(r, limit)
	if err != nil {
		return err
	}
	return decodeFrame(line, v)
}

func decodeFrame(line []byte, v any) error {
	if err := json.Unmarshal(line, v); err != nil {
		return fmt.Errorf("control: malformed frame: %w", err)
	}
	return nil
}

// leaseSeconds is a lease in whole seconds, rounded up so a lease shorter than
// a second is still renewed.
func leaseSeconds(d time.Duration) int {
	if d <= 0 {
		return 0
	}
	return int((d + time.Second - 1) / time.Second)
}
