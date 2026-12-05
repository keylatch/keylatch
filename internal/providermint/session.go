package providermint

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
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
	mintTimeout    = 30 * time.Second
	// failureBackoff is how long a failed mint is remembered.
	failureBackoff = 5 * time.Second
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

	// base is canceled by Close and bounds every mint.
	base   context.Context
	cancel context.CancelFunc

	mu       sync.Mutex
	secret   *Secret
	closed   bool
	minted   bool
	released bool
	flight   *flight
	failErr  error
	failedAt time.Time
}

// flight is one mint in progress that every concurrent caller waits for.
type flight struct {
	done chan struct{}
	err  error
}

// policyCheck is what a passing mint policy yields for a session.
type policyCheck struct {
	lifetime time.Duration
	hosts    []string
	endpoint *Endpoint
}

func checkPolicy(req Request) (policyCheck, error) {
	provider := req.Template.Provider
	var policy config.MintPolicy
	if cp, ok := req.Config.Connections[req.Connection]; ok && cp.Mint != nil {
		policy = *cp.Mint
	}
	if err := req.rejectOtherKeys(provider); err != nil {
		return policyCheck{}, err
	}
	var c policyCheck
	var err error
	switch provider {
	case ProviderGCP:
		var scopes []string
		scopes, c.lifetime, err = mint.CheckGCP(policy.GCP, req.Caller, req.scopeValues("scope"))
		if err == nil {
			c.endpoint = &Endpoint{Protocol: EndpointGCEMetadata, Field: AccessTokenField, Account: policy.GCP.ServiceAccount, Scopes: scopes}
		}
	case ProviderAzure:
		var resource string
		if resource, err = req.oneScope("resource"); err != nil {
			return policyCheck{}, err
		}
		if c.lifetime, err = mint.CheckAzure(policy.Azure, req.Caller, resource); err == nil {
			if c.hosts, err = AzureHosts(policy.Azure); err == nil {
				c.endpoint = &Endpoint{Protocol: EndpointAppServiceIdentity, Field: AccessTokenField, Resource: policy.Azure.Resource}
			}
		}
	case ProviderOAuth:
		if _, c.lifetime, err = mint.CheckOAuth(policy.OAuth, req.Caller, req.scopeValues("scope")); err == nil {
			c.hosts, err = mint.OAuthAPIHosts(policy.OAuth)
		}
	}
	return c, err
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
	c, err := checkPolicy(req)
	if err != nil {
		return nil, err
	}
	if err := audit.Ready(req.Audit); err != nil {
		return nil, fmt.Errorf("the audit log is not available (%v); Keylatch does not mint unaudited credentials", err)
	}
	s := &Session{req: req, now: req.Now, lifetime: c.lifetime, hosts: c.hosts, endpoint: c.endpoint}
	if s.now == nil {
		s.now = time.Now
	}
	s.base, s.cancel = context.WithCancel(context.Background())
	return s, nil
}

var errClosed = errors.New("the credential session is closed")

// token returns a copy of the cached access token: one with more than the
// refresh margin left when fresh is set, any unexpired one otherwise. The
// caller holds mu.
func (s *Session) token(fresh bool) ([]byte, bool) {
	if s.secret == nil {
		return nil, false
	}
	tok := s.secret.Fields[AccessTokenField]
	left := s.secret.ExpiresAt.Sub(s.now())
	if len(tok) == 0 || left <= 0 || (fresh && left <= min(refreshMargin, s.lifetime/4)) {
		return nil, false
	}
	return slices.Clone(tok), true
}

// Value returns a copy of the access token, minting one on first use and again
// when less than min(2m, lifetime/4) of it is left. Concurrent callers share
// one mint. A failed re-mint keeps serving the old token while it is valid, and
// a failure is remembered for a few seconds so a provider that is down is not
// asked once per request.
func (s *Session) Value(ctx context.Context, field string) ([]byte, error) {
	if field != AccessTokenField {
		return nil, fmt.Errorf("the %s session has no field %q", s.req.Template.Provider, field)
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, errClosed
	}
	if tok, ok := s.token(true); ok {
		s.mu.Unlock()
		return tok, nil
	}
	if s.failErr != nil && s.now().Sub(s.failedAt) < failureBackoff {
		err := s.failErr
		tok, ok := s.token(false)
		s.mu.Unlock()
		if ok {
			return tok, nil
		}
		return nil, err
	}
	f := s.flight
	if f == nil {
		f = &flight{done: make(chan struct{})}
		s.flight = f
		go s.mint(f)
	}
	s.mu.Unlock()

	select {
	case <-f.done:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.base.Done():
		return nil, errClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errClosed
	}
	if tok, ok := s.token(false); ok {
		return tok, nil
	}
	if f.err != nil {
		return nil, f.err
	}
	return nil, fmt.Errorf("%w: the provider issued no usable access token", ErrUsage)
}

// mint runs the one mint of a flight and installs its token.
func (s *Session) mint(f *flight) {
	ctx, cancel := context.WithTimeout(s.base, mintTimeout)
	secret, err := s.mintOnce(ctx)
	cancel()

	s.mu.Lock()
	s.flight = nil
	var old *Secret
	switch {
	case err != nil:
		f.err = err
		s.failErr, s.failedAt = err, s.now()
		if policyRefused(err) {
			// A refusing policy ends the old token too; it is not served on.
			old, s.secret = s.secret, nil
		}
	case s.closed:
		f.err = errClosed
	default:
		old, s.secret = s.secret, secret
		s.failErr = nil
		s.minted = true
	}
	// Close ran while the mint was in flight: nothing holds the token any more.
	late := err == nil && s.closed
	if late {
		s.minted = true
	}
	release := late && !s.released
	if release {
		s.released = true
	}
	s.mu.Unlock()
	close(f.done)

	if old != nil {
		_ = old.Close()
	}
	if late {
		if release {
			s.emitReleased(secret)
		}
		_ = secret.Close()
	}
}

// mintOnce re-checks the mint policy, from the trusted source it was opened
// with, and mints. A policy that now refuses is audited as denied.
func (s *Session) mintOnce(ctx context.Context) (*Secret, error) {
	req := s.req
	if req.Policy != nil {
		cfg, err := req.Policy()
		if err != nil {
			err = fmt.Errorf("%w: the mint policy cannot be read: %v", mint.ErrDenied, err)
			s.auditDenied(ctx)
			return nil, err
		}
		req.Config = cfg
	}
	if _, err := checkPolicy(req); err != nil {
		if policyRefused(err) {
			s.auditDenied(ctx)
		}
		return nil, err
	}
	secret, err := Mint(ctx, req)
	if err != nil {
		return nil, err
	}
	tok, ok := secret.Value(AccessTokenField)
	defer clear(tok)
	if !ok || len(tok) == 0 {
		_ = secret.Close()
		return nil, fmt.Errorf("%w: the provider issued no access token", ErrUsage)
	}
	return secret, nil
}

func policyRefused(err error) bool {
	return errors.Is(err, mint.ErrDenied) || errors.Is(err, mint.ErrInvalidPolicy) || errors.Is(err, mint.ErrInvalidProviderPolicy)
}

func (s *Session) auditDenied(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), releaseTimeout)
	defer cancel()
	if err := emit(ctx, s.req, &Secret{}, audit.OutcomeDenied, "policy_denied"); err != nil {
		slog.Warn("could not record a refused credential mint", "provider", s.req.Template.Provider, "error", err)
	}
}

func (s *Session) emitReleased(secret *Secret) {
	var granted Secret
	if secret != nil {
		granted.Scope, granted.ExpiresAt = secret.Scope, secret.ExpiresAt
	}
	ctx, cancel := context.WithTimeout(context.Background(), releaseTimeout)
	defer cancel()
	if err := emit(ctx, s.req, &granted, audit.OutcomeOK, "released"); err != nil {
		slog.Warn("could not record the end of a credential session", "provider", s.req.Template.Provider, "error", err)
	}
}

// Close wipes the cached token, cancels a mint in flight and records that the
// session ended when it ever held a token.
func (s *Session) Close() {
	s.mu.Lock()
	secret, done, minted := s.secret, s.closed, s.minted
	s.secret, s.closed = nil, true
	release := !done && minted && !s.released
	if release {
		s.released = true
	}
	s.mu.Unlock()
	s.cancel()
	if done {
		return
	}
	if release {
		s.emitReleased(secret)
	}
	if secret != nil {
		_ = secret.Close()
	}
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
