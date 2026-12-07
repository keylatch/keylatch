package cli

import "github.com/keylatch/keylatch/internal/brokerd"

func init() {
	platformPrepare = macPrepare
	platformEnroll = macEnrolled
	platformRevoke = macRevoke
	macCheckProgram = brokerd.MacCheckProgram
	macLock = brokerd.MacServiceLock
}
