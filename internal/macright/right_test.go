package macright

import (
	"strings"
	"testing"
)

func TestInstalledRightPassesItsOwnCheck(t *testing.T) {
	if err := Check([]byte(Plist)); err != nil {
		t.Fatalf("the plist the installer writes fails the check: %v", err)
	}
}

// The right asks the session owner, every time, and never lets root or the
// allow rule through.
func TestInstalledRightAsksAndDoesNotAllow(t *testing.T) {
	p := strings.ReplaceAll(Plist, "\r\n", "\n")
	for _, want := range []string{
		"<key>authenticate-user</key>\n  <true/>",
		"<key>allow-root</key>\n  <false/>",
		"<key>session-owner</key>\n  <true/>",
		"<key>shared</key>\n  <false/>",
		"<key>timeout</key>\n  <integer>0</integer>",
	} {
		if !strings.Contains(p, want) {
			t.Errorf("the right lacks %q", want)
		}
	}
	for _, banned := range []string{"<string>allow</string>", "<key>rule</key>", "<string>rule</string>"} {
		if strings.Contains(p, banned) {
			t.Errorf("the right contains %q", banned)
		}
	}
}

func TestCheckRefusesALoosenedRight(t *testing.T) {
	withKey := func(key, from, to string) string {
		return strings.Replace(Plist, "<key>"+key+"</key>\n  "+from, "<key>"+key+"</key>\n  "+to, 1)
	}
	for name, tc := range map[string]struct {
		plist string
		want  string
	}{
		"allow rule":        {"<plist><dict><key>class</key><string>rule</string><key>rule</key><string>allow</string></dict></plist>", "class"},
		"root allowed":      {withKey("allow-root", "<false/>", "<true/>"), "allow-root"},
		"no authentication": {withKey("authenticate-user", "<true/>", "<false/>"), "authenticate-user"},
		"shared":            {withKey("shared", "<false/>", "<true/>"), "shared"},
		"remembered":        {withKey("timeout", "<integer>0</integer>", "<integer>300</integer>"), "timeout"},
		"missing key":       {strings.Replace(Plist, "<key>group</key>\n  <string>everyone</string>\n  ", "", 1), "group"},
		"not a plist":       {"nothing", "could not be read"},
	} {
		err := Check([]byte(tc.plist))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want an error naming %q", name, err, tc.want)
		}
	}
}

// What `security authorizationdb read` prints has more keys than the installer
// wrote; they do not matter.
func TestCheckIgnoresTheKeysTheSystemAdds(t *testing.T) {
	read := strings.Replace(Plist, "</dict>", `  <key>created</key>
  <real>785000000.5</real>
  <key>modified</key>
  <real>785000000.5</real>
  <key>version</key>
  <integer>1</integer>
  <key>tries</key>
  <integer>10000</integer>
  <key>mechanisms</key>
  <array><string>builtin:authenticate</string></array>
  <key>default-prompt</key>
  <dict><key>en</key><string>Approve.</string></dict>
</dict>`, 1)
	if err := Check([]byte(read)); err != nil {
		t.Fatalf("extra keys failed the check: %v", err)
	}
}
