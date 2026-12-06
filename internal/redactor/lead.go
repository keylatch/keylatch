package redactor

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/bits"
	"path/filepath"
	"slices"
	"syscall"
)

// A leak scan that runs where the secret must not be: the process that reads a
// project as its user may be read by that user's other processes, so it is given
// no value, and no hash it could use to confirm a guess of one. For each way a
// secret can be written (every variant the matcher knows), the plan holds only a
// short keyed tag of the first bytes of the variant. The scanner reports where in
// the changed files a window of that length has one of the tags and returns the
// bytes that follow; the one who holds the values compares them. A tag of 32
// bits is shared by about 2^96 windows of 16 bytes, so a tag does not say what a
// window holds, and most reports are false positives the holder discards.
//
// What is left to a process that reads the plan: a secret with too little
// entropy to be out of reach of a search of 2^32 values is as good as given, so
// the broker's secrets are API keys and passwords the user chose long enough.

const (
	// LeadLen is how many bytes of a variant its tag covers; a shorter variant is
	// covered whole.
	LeadLen = 16

	// MaxUnscanned bounds how many changed files too large to read a report names;
	// more make the scan incomplete.
	MaxUnscanned = 64

	// maxTake bounds the bytes returned with a candidate, which is the longest
	// variant of the plan; a plan with a longer one is refused.
	maxTake = 32 << 10

	// leadMod is the prime 2^61-1 the tags are computed in.
	leadMod = 1<<61 - 1
)

// LeadPlan is what the scanner is given: no secret, no encoding of one.
type LeadPlan struct {
	// Base is the per-run key of the tag function: a number below the modulus
	// that the holder of the values draws at random for every run.
	Base uint64 `json:"base"`
	// Windows holds, for each window length, the tags to look for.
	Windows []LeadWindow `json:"windows"`
	// Take is the number of bytes to return with a candidate.
	Take int `json:"take"`
	// MaxCandidates and MaxBytes bound what a scan returns; a scan that would
	// return more is reported incomplete.
	MaxCandidates int `json:"max_candidates"`
	MaxBytes      int `json:"max_bytes"`
}

// LeadWindow is the tags of the windows of one length.
type LeadWindow struct {
	Len  int      `json:"len"`
	Tags []uint32 `json:"tags"`
}

// LeadHit is a place where a window had a tag of the plan: the file, as a path
// below the project, and the bytes from there. Name is set when the match is in
// the file's name, whose bytes are returned.
type LeadHit struct {
	Path string `json:"path"`
	Name bool   `json:"name,omitempty"`
	Data []byte `json:"data"`
}

// LeadReport is the outcome of a scan. A scan that did not look at everything
// says so: Incomplete when it stopped at a bound or could not read part of the
// project, Unscanned for changed files too large to read, Unreadable for the
// paths it could not read (the walk goes on past them), Unavailable (with why)
// when the project was not recorded before the run, so nothing could be compared.
type LeadReport struct {
	Hits        []LeadHit `json:"hits,omitempty"`
	Unscanned   []string  `json:"unscanned,omitempty"`
	Unreadable  []string  `json:"unreadable,omitempty"`
	Incomplete  bool      `json:"incomplete,omitempty"`
	Unavailable string    `json:"unavailable,omitempty"`
}

// NewLeadPlan builds the plan for secrets under a key. It fails when a variant
// is too long to return with a candidate.
func NewLeadPlan(secrets [][]byte, base uint64) (LeadPlan, error) {
	if base < 2 || base >= leadMod {
		return LeadPlan{}, errors.New("redactor: the tag key is out of range")
	}
	byLen := map[int]map[uint32]struct{}{}
	take := 0
	for _, secret := range secrets {
		if len(secret) < minSecretLen {
			continue
		}
		for _, v := range variantsOf(secret) {
			if len(v.data) > maxTake {
				return LeadPlan{}, fmt.Errorf("redactor: a value is too long to scan for (%d bytes)", len(v.data))
			}
			take = max(take, len(v.data))
			n := min(len(v.data), LeadLen)
			if byLen[n] == nil {
				byLen[n] = map[uint32]struct{}{}
			}
			byLen[n][leadTag(base, v.data[:n])] = struct{}{}
		}
	}
	plan := LeadPlan{Base: base, Take: take, MaxCandidates: 512, MaxBytes: 256 << 10}
	for n, tags := range byLen {
		w := LeadWindow{Len: n}
		for t := range tags {
			w.Tags = append(w.Tags, t)
		}
		plan.Windows = append(plan.Windows, w)
	}
	return plan, nil
}

// Valid refuses a plan whose bounds a report could not stay within: what a
// scan returns has to fit one frame of the protocol that carries it.
func (p LeadPlan) Valid() error {
	switch {
	case p.Base < 2 || p.Base >= leadMod:
		return errors.New("redactor: the tag key is out of range")
	case p.Take < 0 || p.Take > maxTake:
		return errors.New("redactor: the bytes to return with a candidate are out of range")
	case p.MaxCandidates < 0 || p.MaxCandidates > 512 || p.MaxBytes < 0 || p.MaxBytes > 256<<10:
		return errors.New("redactor: the bounds of a scan's report are out of range")
	}
	for _, w := range p.Windows {
		if w.Len < 1 || w.Len > LeadLen {
			return errors.New("redactor: a window length is out of range")
		}
	}
	return nil
}

// Confirm reports whether data, which a scan returned for a candidate, carries a
// value of m where the plan says it should: a window of the plan's length with a
// tag of the plan starts at the position the value starts at. A hit in a file's
// content starts at offset 0; one in a file's name may start anywhere in the
// name. A report that does not satisfy this is not evidence of the value, and a
// holder that compared it freely would answer whether a guess is the value.
func (p LeadPlan) Confirm(m *Matcher, data []byte, anywhere bool) bool {
	last := 0
	if anywhere {
		last = len(data) - 1
	}
	for i := 0; i <= last && i < len(data); i++ {
		if p.hasTagAt(data[i:]) && m.StartsWith(data[i:]) {
			return true
		}
	}
	return false
}

func (p LeadPlan) hasTagAt(window []byte) bool {
	for _, w := range p.Windows {
		if len(window) < w.Len {
			continue
		}
		t := leadTag(p.Base, window[:w.Len])
		for _, have := range w.Tags {
			if have == t {
				return true
			}
		}
	}
	return false
}

// Empty reports whether the plan looks for nothing.
func (p LeadPlan) Empty() bool { return len(p.Windows) == 0 }

func mulMod(a, b uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	r := (lo & leadMod) + (lo >> 61) + (hi << 3)
	r = (r & leadMod) + (r >> 61)
	if r >= leadMod {
		r -= leadMod
	}
	return r
}

func addMod(a, b uint64) uint64 {
	r := a + b
	if r >= leadMod {
		r -= leadMod
	}
	return r
}

func subMod(a, b uint64) uint64 {
	if a >= b {
		return a - b
	}
	return a + leadMod - b
}

// tagOf is the tag of a polynomial hash value: its top 32 bits.
func tagOf(h uint64) uint32 { return uint32(h >> 29) } //nolint:gosec // G115: the value is below 2^61, so the shift leaves 32 bits

func leadTag(base uint64, window []byte) uint32 {
	var h uint64
	for _, b := range window {
		h = addMod(mulMod(h, base), uint64(b)+1)
	}
	return tagOf(h)
}

// roller computes the tag of every window of one length as bytes are fed to it.
type roller struct {
	n      int
	base   uint64
	pow    uint64 // base^n
	h      uint64
	ring   []byte
	pos    int
	seen   int
	tags   map[uint32]struct{}
	filter []uint64
}

const filterBits = 22

func newRoller(base uint64, w LeadWindow) *roller {
	r := &roller{n: w.Len, base: base, ring: make([]byte, w.Len), tags: make(map[uint32]struct{}, len(w.Tags)), filter: make([]uint64, 1<<(filterBits-6))}
	r.pow = 1
	for i := 0; i < w.Len; i++ {
		r.pow = mulMod(r.pow, base)
	}
	for _, t := range w.Tags {
		r.tags[t] = struct{}{}
		i := t & (1<<filterBits - 1)
		r.filter[i>>6] |= 1 << (i & 63)
	}
	return r
}

// feed adds one byte and reports whether the window that ends with it has a tag
// of the plan, with the offset where the window starts.
func (r *roller) feed(b byte, at int64) (hit bool, start int64) {
	h := addMod(mulMod(r.h, r.base), uint64(b)+1)
	if r.seen >= r.n {
		h = subMod(h, mulMod(uint64(r.ring[r.pos])+1, r.pow))
	}
	r.h = h
	r.ring[r.pos] = b
	r.pos = (r.pos + 1) % r.n
	r.seen++
	if r.seen < r.n {
		return false, 0
	}
	t := tagOf(r.h)
	i := t & (1<<filterBits - 1)
	if r.filter[i>>6]&(1<<(i&63)) == 0 {
		return false, 0
	}
	if _, ok := r.tags[t]; !ok {
		return false, 0
	}
	return true, at - int64(r.n) + 1
}

// LeadScan looks, as the process that calls it, at the files under the
// snapshot's root that are new or changed since the snapshot, and at their names,
// and reports where a window has a tag of the plan.
func LeadScan(plan LeadPlan, before *Snapshot) LeadReport {
	var rep LeadReport
	if plan.Empty() {
		return rep
	}
	total := 0
	walkFilesLenient(before.root, func(path string, info fs.FileInfo) error {
		if old, ok := before.files[path]; ok && old == stampOf(info) {
			return nil
		}
		rel, err := filepath.Rel(before.root, path)
		if err != nil {
			rel = path
		}
		rel = filepath.ToSlash(rel)
		add := func(h LeadHit) bool {
			if len(rep.Hits) >= plan.MaxCandidates || total+len(h.Data)+len(h.Path) > plan.MaxBytes {
				rep.Incomplete = true
				return false
			}
			total += len(h.Data) + len(h.Path)
			rep.Hits = append(rep.Hits, h)
			return true
		}
		name := filepath.Base(path)
		if hits := scanReader(plan, bytes.NewReader([]byte(name))); len(hits) > 0 {
			if !add(LeadHit{Path: rel, Name: true, Data: []byte(name)}) {
				return nil
			}
		}
		if info.Size() > maxScanSize {
			if len(rep.Unscanned) >= MaxUnscanned || total+len(rel) > plan.MaxBytes {
				rep.Incomplete = true
				return nil
			}
			total += len(rel)
			rep.Unscanned = append(rep.Unscanned, rel)
			return nil
		}
		in, err := openRegular(before.root, path)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
				return nil
			}
			return err
		}
		if in == nil {
			return nil
		}
		defer func() { _ = in.Close() }()
		for _, off := range scanReader(plan, in) {
			buf := make([]byte, plan.Take)
			n, rerr := in.ReadAt(buf, off)
			if rerr != nil && !errors.Is(rerr, io.EOF) {
				return rerr
			}
			if !add(LeadHit{Path: rel, Data: buf[:n]}) {
				return nil
			}
		}
		return nil
	}, func(path string, _ error) {
		rep.Incomplete = true
		rel, err := filepath.Rel(before.root, path)
		if err != nil {
			rel = path
		}
		if len(rep.Unreadable) < MaxUnscanned && total+len(rel) <= plan.MaxBytes {
			total += len(rel)
			rep.Unreadable = append(rep.Unreadable, filepath.ToSlash(rel))
		}
	})
	return rep
}

// scanReader returns the offsets, in order, where a window of the plan starts
// that has one of its tags.
func scanReader(plan LeadPlan, r io.Reader) []int64 {
	rollers := make([]*roller, len(plan.Windows))
	for i, w := range plan.Windows {
		rollers[i] = newRoller(plan.Base, w)
	}
	found := map[int64]struct{}{}
	var at int64
	buf := make([]byte, 64<<10)
	for {
		n, err := r.Read(buf)
		for _, b := range buf[:n] {
			for _, rl := range rollers {
				if hit, start := rl.feed(b, at); hit {
					found[start] = struct{}{}
				}
			}
			at++
		}
		if err != nil {
			break
		}
	}
	offs := make([]int64, 0, len(found))
	for o := range found {
		offs = append(offs, o)
	}
	slices.Sort(offs)
	return offs
}
