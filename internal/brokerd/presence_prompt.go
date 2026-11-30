package brokerd

import (
	"strings"
	"unicode"
)

// promptMaxLen bounds the text of a presence prompt, and promptWhoMax the part
// that names the requester (its executable and its parent), which a program can
// make long by where it lives or what it is called: whatever its length, the
// operation and its details still fit.
const (
	promptMaxLen = 512
	promptWhoMax = 120
)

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
	return singleLine(capText(singleLine(who), promptWhoMax) + " - " + action + ": " + details)
}

// capText cuts s to at most n bytes at a character boundary, marking the cut.
func capText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n-3], "") + "..."
}

// singleLine makes s one line of printable text of bounded length. Control
// characters end a field, and format characters (the bidirectional controls,
// zero-width and invisible marks) are dropped: they change how text reads
// without showing up in it, so a name could otherwise make "approve" read as
// something else.
func singleLine(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) || r == ' ' || r == ' ' {
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f }), " ")
	return capText(s, promptMaxLen)
}
