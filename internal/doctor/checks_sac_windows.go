//go:build windows

package doctor

import (
	"context"
	"errors"
	"fmt"

	"golang.org/x/sys/windows/registry"
)

// Smart App Control is Windows 11's allow-list for programs. While it enforces,
// it refuses every executable that is not signed or known to Microsoft, which
// includes unsigned keylatch builds. The state is the DWORD
// VerifiedAndReputablePolicyState under the Code Integrity policy key: 0 off,
// 1 enforce, 2 evaluation.
const (
	sacKey   = `SYSTEM\CurrentControlSet\Control\CI\Policy`
	sacValue = "VerifiedAndReputablePolicyState"
)

const (
	sacOff = iota
	sacEnforce
	sacEvaluation
)

// sacReader reads the Smart App Control state. found is false on a machine
// that has no such value (Windows 10, or a Windows 11 build without it).
type sacReader func() (state uint64, found bool, err error)

func registrySAC(root registry.Key, path string) sacReader {
	return func() (uint64, bool, error) {
		k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
		if errors.Is(err, registry.ErrNotExist) {
			return 0, false, nil
		}
		if err != nil {
			return 0, false, err
		}
		defer func() { _ = k.Close() }()
		v, _, err := k.GetIntegerValue(sacValue)
		if errors.Is(err, registry.ErrNotExist) {
			return 0, false, nil
		}
		return v, err == nil, err
	}
}

// smartAppControlRow reports Smart App Control. It never advises turning it
// off: that cannot be undone without reinstalling Windows.
func smartAppControlRow(read sacReader) Status {
	st := Status{Name: "windows.smart_app_control", Section: "environment", OK: true, Tags: []string{"windows"}}
	state, found, err := read()
	switch {
	case err != nil:
		st.Warn = true
		st.Detail = "Smart App Control could not be read: " + err.Error()
	case !found || state == sacOff:
		st.Detail = "Smart App Control is off"
	case state == sacEnforce:
		st.Warn = true
		st.Detail = "Smart App Control is on: Windows blocks programs that are not signed, so an unsigned keylatch build cannot run on this machine"
		st.Fix = sacFix
	case state == sacEvaluation:
		st.Warn = true
		st.Detail = "Smart App Control is in evaluation: Windows may switch it on, and then it blocks programs that are not signed, including unsigned keylatch builds"
		st.Fix = sacFix
	default:
		st.Warn = true
		st.Detail = fmt.Sprintf("Smart App Control reports an unknown state (%d)", state)
	}
	return st
}

const sacFix = "Use a signed keylatch release when one is published, or run keylatch on Linux or in a container. Turning Smart App Control off cannot be undone without reinstalling Windows, so keylatch does not suggest it"

// smartAppControlChecks is the doctor row for Smart App Control.
func smartAppControlChecks() []namedCheck {
	return []namedCheck{plain("environment", func(context.Context) Status {
		return smartAppControlRow(registrySAC(registry.LOCAL_MACHINE, sacKey))
	})}
}
