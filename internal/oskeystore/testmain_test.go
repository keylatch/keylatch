package oskeystore

import (
	"fmt"
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	if err := prepareMacTests(); err != nil {
		fmt.Fprintln(os.Stderr, "oskeystore tests:", err)
		os.Exit(2)
	}
	testGuardOff = true
	os.Exit(m.Run())
}
