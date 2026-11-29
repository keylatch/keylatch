package brokerd

import "strings"

// promptMaxLen bounds the text of a presence prompt.
const promptMaxLen = 512

// promptLine is the text above the password field of a presence prompt. It is
// built from the daemon's description of the operation, never from the
// client's words, and it is one line, so a name the requester chose cannot
// start a line that reads like part of the dialog: who asked comes first, then
// the operation, then the details, so a long description is cut where it
// matters least.
func promptLine(action, summary string) string {
	who, details, ok := strings.Cut(summary, "\n")
	if !ok || !strings.HasPrefix(who, "Requested by ") {
		who, details = "Requested by an unknown program", summary
	}
	return singleLine(who + " - " + action + ": " + details)
}

// singleLine makes s one line of printable text of bounded length.
func singleLine(s string) string {
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f }), " ")
	if len(s) > promptMaxLen {
		s = strings.ToValidUTF8(s[:promptMaxLen-3], "") + "..."
	}
	return s
}
