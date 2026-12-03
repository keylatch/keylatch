package doctor

import (
	"errors"
	"io/fs"
	"strings"
	"testing"
)

func TestPtraceScopeRow(t *testing.T) {
	read := func(s string, err error) func() ([]byte, error) {
		return func() ([]byte, error) { return []byte(s), err }
	}
	for _, c := range []struct {
		name     string
		read     func() ([]byte, error)
		warn     bool
		wantFix  bool
		wantText string
	}{
		{"open", read("0\n", nil), true, true, "is 0"},
		{"children only", read("1\n", nil), false, false, "is 1"},
		{"admin only", read("2\n", nil), false, false, "is 2"},
		{"disabled", read("3\n", nil), false, false, "is 3"},
		{"no Yama", read("", fs.ErrNotExist), false, false, "not present"},
		{"unreadable", read("", fs.ErrPermission), true, false, "could not be read"},
		{"garbage", read("x", nil), true, false, "not a number"},
		{"other error", read("", errors.New("boom")), false, false, "not present"},
	} {
		t.Run(c.name, func(t *testing.T) {
			st := ptraceScopeRow(c.read, false)
			if !st.OK || st.Warn != c.warn || (st.Fix != "") != c.wantFix {
				t.Fatalf("%+v", st)
			}
			if !strings.Contains(st.Detail, c.wantText) {
				t.Fatalf("detail %q lacks %q", st.Detail, c.wantText)
			}
		})
	}
}

func TestPtraceScopeRowIsQuietUnderTheBroker(t *testing.T) {
	st := ptraceScopeRow(func() ([]byte, error) { return []byte("0\n"), nil }, true)
	if st.Warn || st.Fix != "" || !st.OK {
		t.Fatalf("%+v", st)
	}
}
