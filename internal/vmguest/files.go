package vmguest

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Apply writes the guest files and adds the include block to ~/.gitconfig.
// Existing git settings are kept; running it again replaces its own block and
// files. It refuses to replace a ~/.local/bin/gh it did not write.
func Apply(c Config) error {
	files, err := c.Render()
	if err != nil {
		return err
	}
	v, _ := c.validate()
	if err := ensureDir(v.ConfigDir, true); err != nil {
		return err
	}
	for _, f := range files {
		if f.Path == v.GHWrapper {
			if err := ensureDir(filepath.Dir(f.Path), false); err != nil {
				return err
			}
			if b, err := os.ReadFile(f.Path); err == nil && !bytes.Contains(b, []byte(marker)) {
				return fmt.Errorf("%s exists and is not managed by keylatch", f.Path)
			}
		}
		if err := writeAtomic(f.Path, f.Mode, f.Content); err != nil {
			return err
		}
	}
	if v.ghPath == "" {
		if err := removeManaged(v.GHWrapper); err != nil {
			return err
		}
	}
	return editGitConfig(v.GitConfig, func(cur string) (string, error) {
		cur, err := stripBlock(cur)
		if err != nil {
			return "", err
		}
		if cur != "" && !strings.HasSuffix(cur, "\n") {
			cur += "\n"
		}
		return cur + includeBlock(v.Paths), nil
	})
}

// Remove deletes every file Apply and SetToken wrote and the include block,
// then removes the directories it leaves empty. Other content is untouched.
func Remove(home string) error {
	p, err := PathsFor(home)
	if err != nil {
		return err
	}
	if err := editGitConfig(p.GitConfig, stripBlock); err != nil {
		return err
	}
	if err := removeManaged(p.GHWrapper); err != nil {
		return err
	}
	for _, f := range []string{p.CA, p.GitConf, p.GitCredential, p.Token} {
		if err := os.Remove(f); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	for _, d := range []string{p.ConfigDir, filepath.Dir(p.GHWrapper), filepath.Dir(filepath.Dir(p.GHWrapper)), filepath.Dir(p.ConfigDir)} {
		_ = os.Remove(d) // only when empty
	}
	return nil
}

// SetToken stores the guest token, replacing the previous one, in a 0600 file
// that only the helper and wrapper read. The token is read from r so it never
// appears in an argument.
func SetToken(home string, r io.Reader) error {
	p, err := PathsFor(home)
	if err != nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(r, 1024))
	if err != nil {
		return err
	}
	tok := strings.TrimRight(string(b), "\r\n")
	if !tokenRe.MatchString(tok) {
		return errors.New("the token has an unexpected format")
	}
	if err := ensureDir(p.ConfigDir, true); err != nil {
		return err
	}
	return writeAtomic(p.Token, 0o600, []byte(tok+"\n"))
}

func removeManaged(p string) error {
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !bytes.Contains(b, []byte(marker)) {
		return nil
	}
	return os.Remove(p)
}

// ensureDir creates dir and its parents with mode 0700. With tighten, an
// existing dir is set to 0700 as well; otherwise it is left as it is. A
// symlink in its place is refused.
func ensureDir(dir string, tighten bool) error {
	if fi, err := os.Lstat(dir); err == nil && fi.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symbolic link", dir)
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if tighten {
		return os.Chmod(dir, 0o700) //nolint:gosec // a directory needs the execute bit
	}
	return nil
}

// writeAtomic writes through a temporary file in the same directory, so a
// symbolic link at path is replaced rather than followed and no reader sees a
// partial file. The file is 0600 from creation until its final mode is set.
func writeAtomic(p string, mode fs.FileMode, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(p), ".keylatch-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// editGitConfig applies fn to the file's text. A file that becomes empty and
// a file that did not exist and stays empty are removed. A symlinked file is
// edited at its target, and its mode is kept.
func editGitConfig(p string, fn func(string) (string, error)) error {
	target := p
	if t, err := filepath.EvalSymlinks(p); err == nil {
		target = t
	}
	mode := fs.FileMode(0o644)
	cur, err := os.ReadFile(target)
	switch {
	case err == nil:
		if fi, err := os.Stat(target); err == nil {
			mode = fi.Mode().Perm()
		}
	case errors.Is(err, fs.ErrNotExist):
		cur = nil
	default:
		return err
	}
	next, err := fn(string(cur))
	if err != nil {
		return err
	}
	if next == string(cur) {
		return nil
	}
	if strings.TrimSpace(next) == "" {
		if err := os.Remove(target); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	return writeAtomic(target, mode, []byte(next))
}

// stripBlock removes the include block and leaves every other byte alone. It
// fails on a begin line without an end line rather than guess what to delete.
func stripBlock(s string) (string, error) {
	var out strings.Builder
	skipping := false
	for _, raw := range strings.SplitAfter(s, "\n") {
		line := strings.TrimRight(raw, "\r\n")
		switch {
		case !skipping && strings.HasPrefix(line, beginLine):
			skipping = true
		case skipping && line == endLine:
			skipping = false
		case !skipping:
			out.WriteString(raw)
		}
	}
	if skipping {
		return "", errors.New("~/.gitconfig has a keylatch block without an end line; fix it by hand")
	}
	return out.String(), nil
}
