package placeholder

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestSessionSpan(t *testing.T) {
	const ttl, lease, ceiling = 15 * time.Minute, 5 * time.Minute, 7 * 24 * time.Hour
	for _, tc := range []struct {
		name                  string
		lease, limit          time.Duration
		wantInitial, wantLife time.Duration
	}{
		{"fixed lifetime", 0, 0, ttl, ttl},
		{"fixed lifetime under a shorter policy", 0, 2 * time.Minute, 2 * time.Minute, 2 * time.Minute},
		{"leased up to the ceiling", lease, 0, lease, ceiling},
		{"leased up to the policy's TTL", lease, time.Hour, lease, time.Hour},
		{"policy shorter than the lease", lease, time.Minute, time.Minute, time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			initial, life := SessionSpan(ttl, tc.lease, ceiling, tc.limit)
			assert.Equal(t, tc.wantInitial, initial)
			assert.Equal(t, tc.wantLife, life)
		})
	}
}
