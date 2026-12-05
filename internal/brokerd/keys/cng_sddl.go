package keys

// CNGKeySDDL is the access list of the machine key that seals the device root:
// SYSTEM and the broker's service have full control, and the Administrators group
// may delete the key (the standard DELETE right) and nothing else, so an elevated
// purge can remove it without being able to use or read it.
func CNGKeySDDL(serviceSID string) string {
	return "D:(A;;GA;;;SY)(A;;GA;;;" + serviceSID + ")(A;;SD;;;BA)"
}
