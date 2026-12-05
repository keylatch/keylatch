package providermint

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/keylatch/keylatch/internal/audit"
	"github.com/keylatch/keylatch/internal/config"
	"github.com/keylatch/keylatch/internal/policy/mint"
	"github.com/keylatch/keylatch/internal/registry"
)

// AccessTokenField is the one field a Session serves.
const AccessTokenField = "access_token"

// Loopback endpoint protocols a client may serve for a Session.
const (
	EndpointGCEMetadata        = "gce_metadata"
	EndpointAppServiceIdentity = "app_service_identity"
)

const (
	refreshMargin  = 2 * time.Minute
	releaseTimeout = 3 * time.Second
)

// Endpoint describes the loopback token endpoint that SDKs of a provider
// discover their credentials through.
type Endpoint struct {
	// Protocol is EndpointGCEMetadata or EndpointAppServiceIdentity.
	Protocol string
	// Field is the session field the endpoint serves.
	Field string
	// Account is the service account the GCP endpoint reports.
	Account string
	// Scopes are the scopes the GCP endpoint reports and accepts.
	Scopes []string
	// Resource is the one resource the Azure endpoint serves.
	Resource string
}

// Session is the credential behind one placeholder session of a GCP, Azure or
// OAuth connection. It mints the access token on first use and again shortly
// before it expires, and holds it in memory only. It satisfies the placeholder
// package's Credential interface.
type Session struct {
	req      Request
	lifetime time.Duration
	hosts    []string
	endpoint *Endpoint
	now      func() time.Time

	mu     sync.Mutex
	secret *Secret
	closed bool
}

// Open checks the request against the connection's mint policy and returns a
// Session that mints on first use. Nothing is read from the store and no token
// exists until a request needs one.
func Open(ctx context.Context, req Request) (*Session, error) {
	provider := req.Template.Provider
	if provider != ProviderGCP && provider != ProviderAzure && provider != ProviderOAuth {
		return nil, fmt.Errorf("%w: %s cannot be served through placeholders", ErrUsage, provider)
	}
	if req.Namespace == "" {
		req.Namespace = "default"
	}
	req.RuntimeMode = "placeholder"
	var policy config.MintPolicy
	if cp, ok := req.Config.Connections[req.Connection]; ok && cp.Mint != nil {
		policy = *cp.Mint
	}
	if err := req.rejectOtherKeys(provider); err != nil {
		return nil, err
	}

	s := &Session{req: req, now: req.Now}
	if s.now == nil {
		s.now = time.Now
	}
	var err error
	switch provider {
	case ProviderGCP:
		var scopes []string
		scopes, s.lifetime, err = mint.CheckGCP(policy.GCP, req.Caller, req.scopeValues("scope"))
		if err == nil {
			s.endpoint = &Endpoint{Protocol: EndpointGCEMetadata, Field: AccessTokenField, Account: policy.GCP.ServiceAccount, Scopes: scopes}
		}
	case ProviderAzure:
		var resource string
		if resource, err = req.oneScope("resource"); err != nil {
			return nil, err
		}
		if s.lifetime, err = mint.CheckAzure(policy.Azure, req.Caller, resource); err == nil {
			if s.hosts, err = AzureHosts(policy.Azure); err == nil {
				s.endpoint = &Endpoint{Protocol: EndpointAppServiceIdentity, Field: AccessTokenField, Resource: policy.Azure.Resource}
			}
		}
	case ProviderOAuth:
		if _, s.lifetime, err = mint.CheckOAuth(policy.OAuth, req.Caller, req.scopeValues("scope")); err == nil {
			s.hosts, err = mint.OAuthAPIHosts(policy.OAuth)
		}
	}
	if err != nil {
		return nil, err
	}
	if err := audit.Ready(req.Audit); err != nil {
		return nil, fmt.Errorf("the audit log is not available (%v); Keylatch does not mint unaudited credentials", err)
	}
	return s, nil
}

// Value returns a copy of the access token, minting one on first use and again
// when less than min(2m, lifetime/4) of it is left.
func (s *Session) Value(ctx context.Context, field string) ([]byte, error) {
	if field != AccessTokenField {
		return nil, fmt.Errorf("the %s session has no field %q", s.req.Template.Provider, field)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errors.New("the credential session is closed")
	}
	if s.secret != nil {
		if tok, ok := s.secret.Value(AccessTokenField); ok && len(tok) > 0 && s.secret.ExpiresAt.Sub(s.now()) > min(refreshMargin, s.lifetime/4) {
			return tok, nil
		}
		_ = s.secret.Close()
		s.secret = nil
	}
	secret, err := Mint(ctx, s.req)
	if err != nil {
		return nil, err
	}
	tok, ok := secret.Value(AccessTokenField)
	if !ok || len(tok) == 0 {
		_ = secret.Close()
		return nil, fmt.Errorf("%w: the provider issued no access token", ErrUsage)
	}
	s.secret = secret
	return tok, nil
}

// Close wipes the cached token and records that the session ended.
func (s *Session) Close() {
	s.mu.Lock()
	secret, done := s.secret, s.closed
	s.secret, s.closed = nil, true
	s.mu.Unlock()
	if done {
		return
	}
	var granted Secret
	if secret != nil {
		granted.Scope, granted.ExpiresAt = secret.Scope, secret.ExpiresAt
		_ = secret.Close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), releaseTimeout)
	defer cancel()
	_ = emit(ctx, s.req, &granted, audit.OutcomeOK, "released")
}

// Bind narrows a copy of the provider template to the hosts the session may
// send its token to, with the access token in one Authorization Bearer slot.
func (s *Session) Bind(t registry.ConnectionTemplate) (registry.ConnectionTemplate, error) {
	if s.req.Template.Provider == ProviderGCP {
		return t, nil
	}
	if len(s.hosts) == 0 {
		return t, fmt.Errorf("%w: the %s session has no hosts to bind", ErrUsage, s.req.Template.Provider)
	}
	t.Hosts = slices.Clone(s.hosts)
	t.Slots = []registry.Slot{{
		Field: AccessTokenField, In: registry.SlotHeader, Name: "Authorization", Scheme: "Bearer", Hosts: slices.Clone(s.hosts),
	}}
	return t, nil
}

// Endpoint describes the loopback token endpoint SDKs of the provider look
// for, or nil when the provider has none.
func (s *Session) Endpoint() *Endpoint {
	if s.endpoint == nil {
		return nil
	}
	e := *s.endpoint
	e.Scopes = slices.Clone(e.Scopes)
	return &e
}
