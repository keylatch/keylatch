//go:build windows

package winprompt

import (
	"context"
	"net"
	"time"

	"github.com/keylatch/keylatch/internal/winpipe"
)

// onSecureDesktop makes the secure desktop the one in view for as long as the
// inner prompt is up.
type onSecureDesktop struct{ inner Prompter }

func (s onSecureDesktop) Prompt(ctx context.Context, account, text string) ([]byte, error) {
	restore, err := ShowSecureDesktop()
	if err != nil {
		return nil, err
	}
	defer restore()
	return s.inner.Prompt(ctx, account, text)
}

// systemPrompter is the prompt a person answers: the system's credential
// prompt first, and the plain dialog only when the credential prompt reports
// one of the known errors for not running in this context, on the secure
// desktop.
func systemPrompter() Prompter {
	return onSecureDesktop{Fallback{Primary: CredUI{}, Secondary: Dialog{}, UseSecondary: CredUIUnavailable}}
}

// RunUI is the main of the prompt program the helper starts on the secure
// desktop. pipe is the helper's per-request pipe.
func RunUI(pipe string) error {
	return Run(func() (net.Conn, error) {
		c, err := winpipe.Dial(pipe, 10*time.Second)
		if err != nil {
			return nil, err
		}
		return c, nil
	}, NewPrompter())
}
