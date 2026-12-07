//go:build darwin

package brokerd

// applyMac fills in what the macOS broker needs and the caller left unset: the
// device root (a file the daemon account owns; the System keychain only in a
// signed build) and presence through Authorization Services, evaluated by the
// root helper. self is the path of the running daemon binary.
func (o *Options) applyMac(self string) {
	if o.Root == nil {
		store := defaultRootStore(o.StateRoot, self, nil)
		o.Root = store.Load
	}
	if o.Presence == nil {
		o.Presence = &AuthzPresence{}
	}
	if o.Allow == nil {
		o.Allow = macUserUID
	}
}
