// Package macright defines the authorization right the macOS presence check
// asks for and checks that the right in authorizationdb is still that one.
//
// A right is a rule root can rewrite, and a rewrite to the built-in allow rule
// would turn every presence prompt into an approval nobody gave. The installer
// writes Plist; the root helper and doctor read the live right back and compare
// it with Wanted before they trust it.
package macright

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// Name is the right the installer defines and the helper asks for.
const Name = "dev.keylatch.presence"

// Plist is the right of the presence check. The owner of the console session
// authenticates with their own password or Touch ID every time: the credential
// is not shared with other requests and not remembered, and root is not let
// through without authenticating.
const Plist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>class</key>
  <string>user</string>
  <key>comment</key>
  <string>Approve a privileged Keylatch operation.</string>
  <key>authenticate-user</key>
  <true/>
  <key>group</key>
  <string>everyone</string>
  <key>session-owner</key>
  <true/>
  <key>allow-root</key>
  <false/>
  <key>shared</key>
  <false/>
  <key>timeout</key>
  <integer>0</integer>
</dict>
</plist>
`

// Wanted are the keys of the right that make it a right that asks someone.
var Wanted = map[string]any{
	"class":             "user",
	"authenticate-user": true,
	"group":             "everyone",
	"session-owner":     true,
	"allow-root":        false,
	"shared":            false,
	"timeout":           int64(0),
}

// ReadArgs is the command that prints the live right (run as `security`).
var ReadArgs = []string{"authorizationdb", "read", Name}

// Check compares what `security authorizationdb read` printed with Wanted. A
// right that is missing, written with another rule, or loosened in any key
// Wanted names is an error that names the key.
func Check(read []byte) error {
	live, err := parse(read)
	if err != nil {
		return fmt.Errorf("the right %s could not be read: %w", Name, err)
	}
	// The class first: a right redefined with a rule has none of the others.
	keys := []string{"class"}
	var rest []string
	for k := range Wanted {
		if k != "class" {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	keys = append(keys, rest...)
	for _, k := range keys {
		got, ok := live[k]
		if !ok {
			return fmt.Errorf("the right %s has no %q, which the installer sets", Name, k)
		}
		if got != Wanted[k] {
			return fmt.Errorf("the right %s has %s = %v, not the %v the installer sets", Name, k, got, Wanted[k])
		}
	}
	return nil
}

// parse reads the top-level keys of an XML property list whose values are
// strings, booleans and numbers; other values are kept as a marker, since no
// key Wanted names has one.
func parse(b []byte) (map[string]any, error) {
	dec := xml.NewDecoder(bytes.NewReader(b))
	dec.Strict = false
	out := map[string]any{}
	depth := 0
	var key string
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			if depth != 3 { // plist > dict > value
				continue
			}
			switch t.Name.Local {
			case "key":
				var s string
				if err := dec.DecodeElement(&s, &t); err != nil {
					return nil, err
				}
				depth--
				key = strings.TrimSpace(s)
			case "string":
				var s string
				if err := dec.DecodeElement(&s, &t); err != nil {
					return nil, err
				}
				depth--
				out[key] = s
			case "true", "false":
				out[key] = t.Name.Local == "true"
				if err := dec.Skip(); err != nil {
					return nil, err
				}
				depth--
			case "integer":
				var s string
				if err := dec.DecodeElement(&s, &t); err != nil {
					return nil, err
				}
				depth--
				n, perr := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
				if perr != nil {
					return nil, perr
				}
				out[key] = n
			default:
				out[key] = "<" + t.Name.Local + ">"
				if err := dec.Skip(); err != nil {
					return nil, err
				}
				depth--
			}
		case xml.EndElement:
			depth--
		}
	}
	if len(out) == 0 {
		return nil, errors.New("it is not a property list of a right")
	}
	return out, nil
}
