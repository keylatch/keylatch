package oskeystore

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	testGuardOff = true
	os.Exit(m.Run())
}
