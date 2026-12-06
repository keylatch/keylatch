//go:build darwin || linux

package contained

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The request the launcher is given carries the plan and no value.
func TestTheLauncherIsNeverGivenAValue(t *testing.T) {
	spec := Spec{Argv: []string{"true"}, Scan: scanPlan(t)}
	body, err := json.Marshal(helperRequest{V: helperVersion, Op: opStart, Spec: &spec})
	require.NoError(t, err)
	assert.NotContains(t, string(body), scanSecret)
	assert.Contains(t, string(body), `"scan"`)
}

// The plan of the scan is not in the launch request: the launcher is sent it
// once the run has started, after it has made itself undebuggable, and the
// request says only that a plan follows.
func TestHelperSendsThePlanAfterTheRunStarted(t *testing.T) {
	controls := make(chan helperControl, 1)
	w := newHelperWorld(t, func(w *helperWorld) {
		w.h.spawn = func(lr launchRequest, _ [3]*os.File, _ []*os.File) (*launcherProc, error) {
			w.mu.Lock()
			w.launched = append(w.launched, lr)
			w.mu.Unlock()
			mine, theirs := w.pair()
			done := make(chan struct{})
			go func() {
				defer close(done)
				_ = writeFrame(theirs, helperEvent{Started: true}, maxFrame)
				var ctl helperControl
				if readFrame(theirs, &ctl, maxStartFrame) == nil {
					controls <- ctl
				}
				code := 0
				_ = writeFrame(theirs, helperEvent{Exit: &code}, maxFrame)
				_ = theirs.Close()
			}()
			return &launcherProc{conn: mine, kill: func() { _ = theirs.Close() }, done: done}, nil
		}
	})
	c := w.dial(t)
	spec := goodSpec(t)
	spec.Scan = scanPlan(t)
	require.NoError(t, sendStart(c, helperRequest{V: helperVersion, Op: opStart, Spec: &spec}, pipes(t, startFDs)))
	require.True(t, readEvent(t, c).Started)

	got := w.launches()
	require.Len(t, got, 1)
	assert.Nil(t, got[0].Spec.Scan, "the launch request holds no plan")
	assert.True(t, got[0].ScanFollows)
	ctl := <-controls
	require.NotNil(t, ctl.Scan, "the plan comes after the start")
	assert.Equal(t, spec.Scan.Base, ctl.Scan.Base)
}
