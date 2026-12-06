package audit

import (
	"crypto/hmac"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"

	audithmac "github.com/keylatch/keylatch/internal/audit/hmac"
)

// checkpointLabel separates the checkpoint MAC from the chain MAC, which is
// computed over whole log lines (they start with base64 of a JSON object, never
// with this label).
const checkpointLabel = "keylatch/audit/prune-checkpoint/v1"

// checkpointSuffix names the file next to a log that records where a prune cut
// it.
const checkpointSuffix = ".pruned"

// Checkpoint records the last line a prune removed from a log: its sequence
// number and chain hash (the value the next line's prev_hmac must equal), under
// a MAC keyed with the chain key.
//
// Why it is safe to accept a log that starts after seq 1 only because of one:
//   - Whoever can forge the MAC holds the chain MAC key and can already forge
//     chain lines, so the checkpoint gives no forgery power.
//   - A checkpoint vouches for exactly one boundary: the first line's seq must
//     be Seq+1 and its prev_hmac must equal Hash. Deleting more head lines
//     later, deleting from the middle, or keeping a stale checkpoint after
//     deleting the head of a log that was never pruned there all fail, because
//     seq or prev_hmac no longer match.
//   - Deleting the head without any checkpoint still fails the old rule (seq 1,
//     zero prev_hmac).
//   - Deleting the tail is not what a checkpoint covers; that is what an anchor
//     (audit verify --anchor) detects, unchanged.
//
// Previous holds the point the log satisfied before this prune. Prune writes
// the checkpoint before it swaps in the shorter log, so a crash between the two
// leaves the old log in place; it still starts at the previous point (or at
// seq 1), and verification accepts it through Previous.
type Checkpoint struct {
	Seq      int64       `json:"seq"`
	Hash     string      `json:"hash"`
	MAC      string      `json:"mac"`
	Previous *Checkpoint `json:"previous,omitempty"`
}

// ErrCheckpointInvalid means a prune checkpoint exists but does not vouch for
// the start of the log.
var ErrCheckpointInvalid = errors.New("audit: prune checkpoint does not match the log")

// CheckpointPath returns where the prune checkpoint of the log at path lives.
func CheckpointPath(path string) string { return path + checkpointSuffix }

func checkpointMAC(macKey []byte, seq int64, hash string) string {
	return audithmac.Of(macKey, []byte(checkpointLabel+"\x00"+strconv.FormatInt(seq, 10)+"\x00"+hash))
}

func newCheckpoint(macKey []byte, seq int64, hash string, previous *Checkpoint) Checkpoint {
	var prev *Checkpoint
	if previous != nil {
		p := *previous
		p.Previous = nil
		prev = &p
	}
	return Checkpoint{Seq: seq, Hash: hash, MAC: checkpointMAC(macKey, seq, hash), Previous: prev}
}

func (c *Checkpoint) authentic(macKey []byte) bool {
	return c != nil && c.Seq >= 1 && hmac.Equal([]byte(c.MAC), []byte(checkpointMAC(macKey, c.Seq, c.Hash)))
}

// ParseCheckpoint decodes the bytes of a checkpoint file. It does not
// authenticate them.
func ParseCheckpoint(data []byte) (*Checkpoint, error) {
	var c Checkpoint
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("%w: unreadable: %v", ErrCheckpointInvalid, err)
	}
	return &c, nil
}

// ReadCheckpoint reads the checkpoint next to the log at path. It returns nil
// and no error when there is none.
func ReadCheckpoint(path string) (*Checkpoint, error) {
	data, err := os.ReadFile(CheckpointPath(path)) //nolint:gosec // G304: the checkpoint beside the configured audit log
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("audit: read prune checkpoint: %w", err)
	}
	return ParseCheckpoint(data)
}

// Resolve checks that the checkpoint vouches for a log whose first line has
// sequence number firstSeq and prev_hmac firstPrev, under macKey (see
// DeriveChainMACKey). It returns the sequence number of the last pruned line.
func (c *Checkpoint) Resolve(macKey []byte, firstSeq int64, firstPrev string) (int64, error) {
	if c == nil {
		return 0, fmt.Errorf("%w: none", ErrCheckpointInvalid)
	}
	authentic := false
	var mismatch error
	for p := c; p != nil; p = p.Previous {
		if !p.authentic(macKey) {
			continue
		}
		authentic = true
		switch {
		case p.Seq+1 != firstSeq:
			mismatch = fmt.Errorf("%w: first line seq=%d does not follow the checkpoint at seq %d", ErrCheckpointInvalid, firstSeq, p.Seq)
		case !hmac.Equal([]byte(p.Hash), []byte(firstPrev)):
			mismatch = fmt.Errorf("%w: first line does not chain to the checkpoint at seq %d", ErrCheckpointInvalid, p.Seq)
		default:
			return p.Seq, nil
		}
	}
	if !authentic {
		return 0, fmt.Errorf("%w: its MAC does not verify", ErrCheckpointInvalid)
	}
	return 0, mismatch
}

// writeCheckpoint stores c next to the log at path, replacing any older one
// atomically (temp file, fsync, rename), mode 0600.
func writeCheckpoint(path string, c Checkpoint) error {
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".audit-checkpoint-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	fail := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		return fail(err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, CheckpointPath(path)); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}

// moveCheckpoint renames the checkpoint of the log at from to go with the log
// now at to. A missing checkpoint is not an error.
func moveCheckpoint(from, to string) error {
	err := os.Rename(CheckpointPath(from), CheckpointPath(to))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("audit: move prune checkpoint: %w", err)
	}
	return nil
}

// baseFor returns the checkpoint point the log at path currently starts at, or
// nil when it starts at seq 1 or no authentic point matches its first line.
func baseFor(path string, macKey []byte, first chainHeader) *Checkpoint {
	if first.Seq <= 1 {
		return nil
	}
	cp, err := ReadCheckpoint(path)
	if err != nil || cp == nil {
		return nil
	}
	for p := cp; p != nil; p = p.Previous {
		if p.authentic(macKey) && p.Seq+1 == first.Seq && p.Hash == first.PrevHMAC {
			return p
		}
	}
	return nil
}

// seedFromCheckpoint continues the chain of an empty log from its checkpoint,
// so lines written after a prune removed every line keep their numbering.
func (l *Logger) seedFromCheckpoint() {
	cp, err := ReadCheckpoint(l.path)
	if err != nil || !cp.authentic(l.chainMACKey) {
		return
	}
	l.seq, l.prevHMAC = cp.Seq, cp.Hash
}
