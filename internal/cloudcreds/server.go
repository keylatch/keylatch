// Package cloudcreds serves a fixed access token to cloud SDKs through the local metadata protocols they fall back to.
package cloudcreds

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// tokenSpan is the lifetime reported with every token. The placeholder it
// carries stays valid for the whole run, so a client that fetches again gets
// the same value.
const tokenSpan = time.Hour

// Config binds one endpoint to the identity approved for its run.
type Config struct {
	// Provider is "gcp" or "azure".
	Provider string
	// Token is the value served as the access token: the placeholder the
	// session proxy swaps for the real credential at egress.
	Token string
	// Account and Scopes are what the GCP endpoint reports and accepts.
	Account string
	Scopes  []string
	// Resource is the one resource the Azure endpoint serves.
	Resource string
	Now      func() time.Time
}

// Server serves one token on a loopback listener for one child.
type Server struct {
	cfg               Config
	host, token, base string
	server            *http.Server
	cancel            context.CancelFunc
}

// Start listens on a loopback port. It never binds a public interface. The
// server stops when ctx ends or Close is called.
func Start(ctx context.Context, cfg Config) (*Server, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if cfg.Provider != "gcp" && cfg.Provider != "azure" {
		return nil, errors.New("cloudcreds: unsupported provider")
	}
	if cfg.Token == "" || strings.ContainsAny(cfg.Token, "\r\n") {
		return nil, errors.New("cloudcreds: a token to serve is required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Provider == "gcp" && (cfg.Account == "" || strings.ContainsAny(cfg.Account, "\r\n") || len(cfg.Scopes) == 0) {
		return nil, errors.New("cloudcreds: service account and scopes are required")
	}
	if cfg.Provider == "azure" && cfg.Resource == "" {
		return nil, errors.New("cloudcreds: resource is required")
	}
	cfg.Scopes = slices.Clone(cfg.Scopes)
	s := &Server{cfg: cfg}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		_ = ln.Close()
		return nil, err
	}
	s.token = "klph_" + base64.RawURLEncoding.EncodeToString(raw)
	s.host = ln.Addr().String()
	s.base = "http://" + s.host + "/" + s.token
	ctx, s.cancel = context.WithCancel(ctx)
	s.server = &http.Server{Handler: http.HandlerFunc(s.serve), ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second}
	go func() { _ = s.server.Serve(ln) }()
	go func() { <-ctx.Done(); _ = s.server.Close() }()
	return s, nil
}

// Addr is the loopback host:port the endpoint listens on.
func (s *Server) Addr() string { return s.host }

// MetadataHost is the GCE_METADATA_HOST value, including the session access path.
func (s *Server) MetadataHost() string { return strings.TrimPrefix(s.base, "http://") }

// IdentityEndpoint is the Azure SDK's IDENTITY_ENDPOINT and the IMDS-shaped token route.
func (s *Server) IdentityEndpoint() string { return s.base + "/metadata/identity/oauth2/token" }

// IdentityHeader is the Azure SDK's IDENTITY_HEADER value.
func (s *Server) IdentityHeader() string { return s.token }

// Close stops the endpoint and its open requests.
func (s *Server) Close() {
	s.cancel()
	_ = s.server.Close()
}

func sameScopes(a, b []string) bool {
	a = slices.Clone(a)
	b = slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Host != s.host || r.Method != http.MethodGet || r.Header.Get("Forwarded") != "" || r.Header.Get("X-Forwarded-For") != "" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if s.cfg.Provider == "gcp" && (r.URL.Path == "/" || r.URL.Path == "/"+s.token+"/") {
		s.pingGCP(w, r)
		return
	}
	parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/"), "/", 2)
	if len(parts) != 2 || subtle.ConstantTimeCompare([]byte(parts[0]), []byte(s.token)) != 1 {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if s.cfg.Provider == "gcp" {
		s.serveGCP(w, r)
	} else {
		s.serveAzure(w, r)
	}
}

// pingGCP answers the probe Google client libraries send to decide whether
// they run on Compute Engine: an empty reply that carries the flavor header.
func (s *Server) pingGCP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Metadata-Flavor") != "Google" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	w.Header().Set("Metadata-Flavor", "Google")
}

func (s *Server) serveGCP(w http.ResponseWriter, r *http.Request) {
	path, ok := strings.CutPrefix(r.URL.Path, "/"+s.token+"/computeMetadata/v1/")
	if !ok || r.Header.Get("Metadata-Flavor") != "Google" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	w.Header().Set("Metadata-Flavor", "Google")
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		http.Error(w, "query refused", http.StatusBadRequest)
		return
	}
	if path == "instance/service-accounts/default/token" {
		for key, values := range q {
			if key != "scopes" || len(values) != 1 || !sameScopes(strings.Split(values[0], ","), s.cfg.Scopes) {
				http.Error(w, "scope refused", http.StatusForbidden)
				return
			}
		}
		s.serveToken(w)
		return
	}
	if len(q) != 0 && (path != "instance/service-accounts/default/" || len(q) != 1 || q.Get("recursive") != "true" || len(q["recursive"]) != 1) {
		http.Error(w, "query refused", http.StatusBadRequest)
		return
	}
	switch path {
	case "project/project-id":
		_, project, _ := strings.Cut(s.cfg.Account, "@")
		_, _ = fmt.Fprint(w, strings.TrimSuffix(project, ".iam.gserviceaccount.com"))
	case "instance/service-accounts/":
		_, _ = fmt.Fprint(w, "default\n"+s.cfg.Account+"\n")
	case "instance/service-accounts/default/email":
		_, _ = fmt.Fprint(w, s.cfg.Account)
	case "instance/service-accounts/default/scopes":
		_, _ = fmt.Fprint(w, strings.Join(s.cfg.Scopes, "\n"))
	case "universe/universe-domain":
		http.NotFound(w, r)
	case "instance/service-accounts/default/":
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"email": s.cfg.Account, "aliases": []string{"default"}, "scopes": s.cfg.Scopes})
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) serveAzure(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/"+s.token+"/metadata/identity/oauth2/token" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	header := r.Header.Get("X-IDENTITY-HEADER")
	if (header != "" && subtle.ConstantTimeCompare([]byte(header), []byte(s.token)) != 1) || (header == "" && r.Header.Get("Metadata") != "true") {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		http.Error(w, "query refused", http.StatusBadRequest)
		return
	}
	for key, values := range q {
		if (key != "resource" && key != "api-version") || len(values) != 1 {
			http.Error(w, "query refused", http.StatusBadRequest)
			return
		}
	}
	if strings.TrimRight(q.Get("resource"), "/") != strings.TrimRight(s.cfg.Resource, "/") {
		http.Error(w, "resource refused", http.StatusForbidden)
		return
	}
	if q.Get("api-version") != "2018-02-01" && q.Get("api-version") != "2019-08-01" {
		http.Error(w, "unsupported version", http.StatusBadRequest)
		return
	}
	s.serveToken(w)
}

func (s *Server) serveToken(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	response := map[string]any{"access_token": s.cfg.Token, "token_type": "Bearer", "expires_in": int64(tokenSpan.Seconds())}
	if s.cfg.Provider == "azure" {
		response["expires_in"] = strconv.FormatInt(int64(tokenSpan.Seconds()), 10)
		response["expires_on"] = strconv.FormatInt(s.cfg.Now().Add(tokenSpan).Unix(), 10)
		response["resource"] = s.cfg.Resource
	}
	_ = json.NewEncoder(w).Encode(response)
}
