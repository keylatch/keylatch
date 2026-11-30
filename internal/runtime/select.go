package runtime

import "github.com/keylatch/keylatch/internal/registry"

// Served names the runtimes, beyond gateway and minted, that the process
// asking can serve. A daemon or broker serves them; the in-process command
// line does not.
type Served struct {
	Placeholder bool
	Adapter     bool
}

// Select is the one place that picks the runtime mode for a connection when
// the caller names none: `run` in process and the daemon both ask it.
//
//   - placeholder when the template prefers it, or binds its credential to
//     hosts through slots and the process serves placeholders (a template
//     whose fields are minted is then minted inside the placeholder session);
//   - minted when the template prefers it;
//   - adapter when the template binds a protocol adapter and no slots, and
//     the process serves adapters;
//   - gateway otherwise.
//
// contained is never selected: it is chosen only by an explicit request.
func Select(tmpl registry.ConnectionTemplate, served Served) RuntimeMode {
	preferred := RuntimeMode(tmpl.RuntimeSupport.Preferred)
	b, bound := tmpl.Binding()
	switch {
	case preferred == RuntimePlaceholder:
		return RuntimePlaceholder
	case bound && len(b.Slots) > 0 && served.Placeholder:
		return RuntimePlaceholder
	case preferred == RuntimeMinted:
		return RuntimeMinted
	case bound && len(b.Slots) == 0 && b.Adapter.Kind != "" && served.Adapter:
		return RuntimeAdapter
	}
	return RuntimeGateway
}
