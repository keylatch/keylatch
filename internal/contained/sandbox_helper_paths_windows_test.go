package contained

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestWindowsWithinIgnoresCaseAndSeparators(t *testing.T) {
	assert.True(t, windowsWithin(`C:\Users\Al\.ssh\keys`, `c:\users\al\.SSH`))
	assert.True(t, windowsWithin(`C:\Users\Al`, `C:\Users\Al\`))
	assert.False(t, windowsWithin(`C:\Users\Alex`, `C:\Users\Al`))
	assert.NotEmpty(t, refuseReached(`C:\Users\Al`, []string{`C:\Users\Al\.ssh`}))
	assert.Empty(t, refuseReached(`C:\work`, []string{`C:\Users\Al\.ssh`}))
}
