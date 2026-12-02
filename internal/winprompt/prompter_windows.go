//go:build windows && !keylatch_ci_presence

package winprompt

// NewPrompter returns the prompt the prompt program uses: the one a person
// answers on the secure desktop.
func NewPrompter() Prompter { return systemPrompter() }
