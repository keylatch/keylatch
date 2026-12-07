package placeholder

import (
	"bytes"
	"io"
	"strings"
)

// swap replaces a real credential with its placeholder in a response, so an
// upstream that echoes the credential back never shows it to the child.
type swap struct{ old, new []byte }

func replaceAll(s string, swaps []swap) string {
	for _, w := range swaps {
		if len(w.old) > 0 {
			s = strings.ReplaceAll(s, string(w.old), string(w.new))
		}
	}
	return s
}

// swapReader applies swaps to a stream, holding back only a tail that could still become a value.
type swapReader struct {
	r     io.Reader
	swaps []swap
	carry []byte
	buf   []byte
	out   []byte
	err   error
}

func newSwapReader(r io.Reader, swaps []swap) *swapReader {
	return &swapReader{r: r, swaps: swaps}
}

// pendingTail is the length of the longest suffix of data that is a proper prefix of a value.
func (s *swapReader) pendingTail(data []byte) int {
	longest := 0
	for _, w := range s.swaps {
		for l := min(len(w.old)-1, len(data)); l > longest; l-- {
			if bytes.HasSuffix(data, w.old[:l]) {
				longest = l
				break
			}
		}
	}
	return longest
}

func (s *swapReader) Read(p []byte) (int, error) {
	for len(s.out) == 0 {
		if s.err != nil {
			return 0, s.err
		}
		if s.buf == nil {
			s.buf = make([]byte, 32<<10)
		}
		chunk := s.buf
		n, err := s.r.Read(chunk)
		if err != nil && err != io.EOF {
			// A broken stream must not release the held tail: it may be a prefix of the real value.
			s.out, s.carry, s.err = nil, nil, err
			continue
		}
		data := append(s.carry, chunk[:n]...)
		for _, w := range s.swaps {
			if len(w.old) > 0 {
				data = bytes.ReplaceAll(data, w.old, w.new)
			}
		}
		if err != nil {
			s.out, s.carry, s.err = data, nil, err
			continue
		}
		cut := len(data) - s.pendingTail(data)
		s.out = data[:cut]
		s.carry = append([]byte(nil), data[cut:]...)
	}
	n := copy(p, s.out)
	s.out = s.out[n:]
	return n, nil
}
