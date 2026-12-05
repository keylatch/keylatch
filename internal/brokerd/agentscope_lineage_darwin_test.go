//go:build darwin && cgo

package brokerd

import (
	"context"
	"errors"
	"testing"
)

// A service that nobody registered is an absent extension, not a failure.
func TestXPCLineageOfAnUnregisteredServiceIsAbsent(t *testing.T) {
	c := xpcLineage{service: "ABCDE12345.dev.keylatch.endpointsecurity.absent-test", requirement: "anchor apple"}
	_, err := c.Descends(context.Background(), procRef{pid: 10, version: 1}, procRef{pid: 9, version: 1})
	if !errors.Is(err, errLineageAbsent) {
		t.Fatalf("err = %v, want the extension absent", err)
	}
}
