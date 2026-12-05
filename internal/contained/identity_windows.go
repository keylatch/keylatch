package contained

// FileIdentity has no answer on Windows: an AppContainer is granted access to
// the object itself, which the grant resolves once.
func FileIdentity(string) (dev, ino uint64) { return 0, 0 }
