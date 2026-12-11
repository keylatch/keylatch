package vmtunnel

import (
	"bufio"
	"bytes"
	"strings"
	"unicode"

	gossh "golang.org/x/crypto/ssh"
)

const (
	maxRelayedLines = 5
	maxRelayedWidth = 200
	relayPrefix     = "keylatch: "
)

// SafeStderr picks, from the standard error of a command run on the VM, the
// lines Keylatch's own scripts wrote, and nothing else. What the VM sends is
// text from another computer: it could hold terminal escape sequences or words
// meant to mislead, so only the scripts' own prefix passes, with every
// control and non-printing character removed, at most a few short lines.
func SafeStderr(b []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() && len(out) < maxRelayedLines {
		line := sc.Text()
		if !strings.HasPrefix(line, relayPrefix) {
			continue
		}
		line = strings.Map(func(r rune) rune {
			if r < ' ' || r > '~' || !unicode.IsPrint(r) {
				return -1
			}
			return r
		}, line)
		if len(line) > maxRelayedWidth {
			line = line[:maxRelayedWidth]
		}
		out = append(out, line)
	}
	return out
}

// AcceptedHostKey reads, from the verbose standard error of ssh, the
// fingerprint of the host key ssh accepted for the connection: the line
// "Server host key: TYPE SHA256:...". It is empty when there is none.
func AcceptedHostKey(stderr []byte) string {
	sc := bufio.NewScanner(bytes.NewReader(stderr))
	sc.Buffer(make([]byte, 0, 4096), 1<<20)
	for sc.Scan() {
		_, rest, ok := strings.Cut(sc.Text(), "Server host key: ")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) >= 2 && strings.HasPrefix(f[1], "SHA256:") {
			return f[1]
		}
	}
	return ""
}

// Fingerprint is the SHA256 fingerprint of a public key line "TYPE BASE64",
// in the form ssh prints it, or "" when the line is not a key.
func Fingerprint(key string) string {
	pub, _, _, _, err := gossh.ParseAuthorizedKey([]byte(key))
	if err != nil {
		return ""
	}
	return gossh.FingerprintSHA256(pub)
}

// AcceptedKeys returns the keys of reported whose fingerprint is accepted, the
// one ssh used for this connection. When none matches the VM reported keys
// other than the one the person's own ssh trusted.
func AcceptedKeys(reported []string, accepted string) []string {
	var out []string
	for _, k := range reported {
		if accepted != "" && Fingerprint(k) == accepted {
			out = append(out, k)
		}
	}
	return out
}
