//go:build !(darwin && cgo)

package oskeystore

import "runtime"

func codeSigning() Signing {
	if runtime.GOOS == "darwin" {
		return Signing{Kind: SigningUnknown}
	}
	return Signing{Kind: SigningNotApplicable}
}
