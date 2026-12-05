package control

import (
	"fmt"
	"reflect"

	"github.com/keylatch/keylatch/internal/placeholder"
	"github.com/keylatch/keylatch/internal/policy/mint"
	"github.com/keylatch/keylatch/internal/providermint"
	"github.com/keylatch/keylatch/internal/registry"
)

// boundCredential is a minted credential whose hosts and slot depend on the
// connection's policy. The session opens on the template it returns.
type boundCredential interface {
	Bind(registry.ConnectionTemplate) (registry.ConnectionTemplate, error)
}

// endpointCredential is a minted credential that SDKs discover through a
// loopback token endpoint.
type endpointCredential interface {
	Endpoint() *providermint.Endpoint
}

// bindCredential returns the template a session for cred opens on: the
// template itself, or the narrowed copy cred binds. A copy may set the hosts
// and the one Authorization Bearer slot of the access token and nothing else.
func bindCredential(cred placeholder.Credential, tmpl registry.ConnectionTemplate) (registry.ConnectionTemplate, error) {
	b, ok := cred.(boundCredential)
	if !ok {
		return tmpl, nil
	}
	bound, err := b.Bind(tmpl)
	if err != nil {
		return tmpl, err
	}
	if err := checkBound(tmpl, bound); err != nil {
		return tmpl, fmt.Errorf("%w: connection %q: %v", mint.ErrDenied, tmpl.Provider, err)
	}
	return bound, nil
}

func checkBound(orig, bound registry.ConnectionTemplate) error {
	o, n := orig, bound
	o.Hosts, o.Slots, n.Hosts, n.Slots = nil, nil, nil, nil
	if !reflect.DeepEqual(o, n) {
		return fmt.Errorf("the bound template changes more than its hosts and slots")
	}
	if len(bound.Slots) == 0 {
		return fmt.Errorf("the bound template has no slot")
	}
	for i, s := range bound.Slots {
		if s.Field != providermint.AccessTokenField || s.In != registry.SlotHeader || s.Name != "Authorization" || s.Scheme != "Bearer" || s.Part != "" {
			return fmt.Errorf("slot %d is not the Authorization Bearer slot of %s", i, providermint.AccessTokenField)
		}
	}
	return registry.ValidateBindings(bound)
}

// credentialEndpoint describes the loopback endpoint the client serves for a
// session, with the placeholder it hands out; nil when the credential has none.
func credentialEndpoint(cred placeholder.Credential, placeholders map[string]string) *CredentialEndpoint {
	ec, ok := cred.(endpointCredential)
	if !ok {
		return nil
	}
	e := ec.Endpoint()
	if e == nil {
		return nil
	}
	token, ok := placeholders[e.Field]
	if !ok {
		return nil
	}
	return &CredentialEndpoint{
		Protocol: e.Protocol, Field: e.Field, Token: token, Account: e.Account, Scopes: e.Scopes, Resource: e.Resource,
	}
}
