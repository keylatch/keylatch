//go:build darwin || linux

package contained

import (
	"io"
	"os"
)

// fdSet holds the child-side descriptors the parent closes after the start.
type fdSet []*os.File

// streamSet is the three standard streams of a run: the sandbox's ends and the
// ends the daemon keeps.
type streamSet struct {
	childIn, childOut, childErr *os.File
	stdin                       io.WriteCloser
	stdout, stderr              io.Reader
	master                      *os.File
}

// openStreams makes the pipes of a run, or its pseudo-terminal.
func openStreams(tty *Winsize) (*streamSet, error) {
	if tty != nil {
		master, slave, err := openPTY(*tty)
		if err != nil {
			return nil, err
		}
		return &streamSet{childIn: slave, childOut: slave, childErr: slave, master: master, stdin: keepOpen{master}, stdout: ptyReader{master}}, nil
	}
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		_ = inR.Close()
		_ = inW.Close()
		return nil, err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		for _, f := range []*os.File{inR, inW, outR, outW} {
			_ = f.Close()
		}
		return nil, err
	}
	return &streamSet{childIn: inR, childOut: outW, childErr: errW, stdin: inW, stdout: outR, stderr: errR}, nil
}

// childEnds are the descriptors the daemon closes once the sandbox holds them.
func (s *streamSet) childEnds() fdSet {
	if s.master != nil {
		return fdSet{s.childIn}
	}
	return fdSet{s.childIn, s.childOut, s.childErr}
}

// closeParent releases the daemon's ends of a run that did not start.
func (s *streamSet) closeParent() {
	for _, c := range []any{s.stdin, s.stdout, s.stderr, s.master} {
		if cl, ok := c.(io.Closer); ok {
			_ = cl.Close()
		}
	}
}
