package brokerd

// verifyRootOwned has nothing to check on Windows, which has no macOS helper.
func verifyRootOwned(string, string, uint32) error { return nil }
