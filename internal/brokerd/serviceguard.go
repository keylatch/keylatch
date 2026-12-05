package brokerd

import (
	"errors"
	"fmt"
)

// exitUntrustedImage is the service-specific exit code of a service that did not
// start because its program is one a user could change.
const exitUntrustedImage = 20

// checkHelperImage is the control the broker service applies before it starts a
// helper service (the secure prompt, the sandbox): the image path the service
// control manager holds for the helper must name a program only the
// administrators can change. The helper's own check of itself runs too late to
// be one, since a program a user replaced would just not make it.
func checkHelperImage(name, image string, trusted func(string) (string, bool)) error {
	program := commandProgram(image)
	if program == "" {
		return fmt.Errorf("the %s service has no program to start", name)
	}
	if _, ok := trusted(program); !ok {
		return fmt.Errorf("the %s service is set up to run %s, which a user could change, so the broker did not start it: run 'keylatch setup broker' from an elevated prompt to point it at the protected copy", name, program)
	}
	return nil
}

// checkServiceImage fails unless the program a Windows service runs as is one only
// the administrators can change: under a Program Files folder, owned by the
// administrators, with no entry that lets a user write it or any folder above it.
// The services run as SYSTEM or as the broker's own account, so a program a user
// can replace would be that user's way to run code as them. executable and
// trusted are os.Executable and onboardsys.TrustedExecutable; the service refuses
// to start, and says why in its event log, when this fails.
func checkServiceImage(name string, executable func() (string, error), trusted func(string) (string, bool)) error {
	exe, err := executable()
	if err != nil {
		return fmt.Errorf("the %s service cannot tell which program it runs: %w", name, err)
	}
	if _, ok := trusted(exe); !ok {
		return errors.New("the " + name + " service was started from " + exe + ", which a user could change, so it did not start: run 'keylatch setup broker' from an elevated prompt to put the programs in Program Files and point the service at them")
	}
	return nil
}
