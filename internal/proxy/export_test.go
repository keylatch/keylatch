package proxy

import "time"

// SetClockForTest replaces the injector's clock.
func (g *GitHubInjector) SetClockForTest(now func() time.Time) { g.now = now }
