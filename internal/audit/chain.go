package audit

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	audithmac "github.com/keylatch/keylatch/internal/audit/hmac"
	"github.com/keylatch/keylatch/internal/crypto/envelope"
)

// ChainReport summarizes the result of a VerifyChain call.
type ChainReport struct {
	TotalLines     int
	Verified       int
	FirstBadLine   int // 1-based; 0 means no bad lines found
	FirstBadReason string
	// PrunedThrough is the sequence number of the last line a prune removed
	// before the first line of the log; 0 when the log starts at seq 1.
	PrunedThrough int64
}

// VerifyChain verifies the HMAC chain integrity of the audit log at path.
//
// Dual-mode:
// - auditDEK == nil: header-only mode (no AEAD; chain integrity only).
// - auditDEK != nil: full mode (AEAD-open each event body + chain check).
//
// salt is the chain seed (see ChainSeed) the log was written with. olderDEKs
// open events sealed before the DEK changed.
func VerifyChain(path string, salt []byte, auditDEK []byte, olderDEKs ...[]byte) (ChainReport, error) {
	f, err := os.Open(path)
	if err != nil {
		return ChainReport{}, fmt.Errorf("audit: open log: %w", err)
	}
	defer f.Close() //nolint:errcheck // defer close, error non-actionable after file is opened for reading
	return verifyChain(f, path, salt, auditDEK, olderDEKs)
}

// verifyChain is VerifyChain over r, the contents of the log at path.
func verifyChain(r io.Reader, path string, salt []byte, auditDEK []byte, olderDEKs [][]byte) (ChainReport, error) {
	chainMACKey := DeriveChainMACKey(salt)
	report := ChainReport{}
	var prevComputedHMAC string
	var prevSeq int64

	scanner := newLineScanner(r)
	lineNum := 0
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}
		lineNum++
		report.TotalLines++

		lineBytes := []byte(line)
		parts := strings.SplitN(line, " ", 2)
		if len(parts) != 2 {
			if report.FirstBadLine == 0 {
				report.FirstBadLine = lineNum
				report.FirstBadReason = "malformed line (no space separator)"
			}
			prevComputedHMAC = audithmac.Of(chainMACKey, lineBytes)
			continue
		}

		hdrBytes, err := base64.StdEncoding.DecodeString(parts[0])
		if err != nil {
			if report.FirstBadLine == 0 {
				report.FirstBadLine = lineNum
				report.FirstBadReason = fmt.Sprintf("base64 decode header: %v", err)
			}
			prevComputedHMAC = audithmac.Of(chainMACKey, lineBytes)
			continue
		}

		var hdr chainHeader
		if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
			if report.FirstBadLine == 0 {
				report.FirstBadLine = lineNum
				report.FirstBadReason = fmt.Sprintf("parse chain header: %v", err)
			}
			prevComputedHMAC = audithmac.Of(chainMACKey, lineBytes)
			continue
		}

		// Sequence and chain HMAC validation.
		var lineBad bool
		if lineNum == 1 {
			if reason := checkFirstLine(path, chainMACKey, hdr, &report); reason != "" {
				if report.FirstBadLine == 0 {
					report.FirstBadLine = lineNum
					report.FirstBadReason = reason
				}
				lineBad = true
			}
		} else {
			if hdr.Seq != prevSeq+1 {
				if report.FirstBadLine == 0 {
					report.FirstBadLine = lineNum
					report.FirstBadReason = fmt.Sprintf("seq gap: got %d, want %d", hdr.Seq, prevSeq+1)
				}
				lineBad = true
			}
			if !lineBad && hdr.PrevHMAC != prevComputedHMAC {
				if report.FirstBadLine == 0 {
					report.FirstBadLine = lineNum
					report.FirstBadReason = "chain HMAC mismatch"
				}
				lineBad = true
			}
		}

		// Full verification mode: AEAD-open the event body.
		if !lineBad && auditDEK != nil {
			sealed, err := base64.StdEncoding.DecodeString(parts[1])
			if err != nil || len(sealed) < 24 {
				if report.FirstBadLine == 0 {
					report.FirstBadLine = lineNum
					report.FirstBadReason = "base64 decode sealed body failed"
				}
				lineBad = true
			} else {
				nonce := sealed[:24]
				ct := sealed[24:]
				if _, err := openSealed(append([][]byte{auditDEK}, olderDEKs...), ct, nonce, hdrBytes); err != nil {
					if report.FirstBadLine == 0 {
						report.FirstBadLine = lineNum
						report.FirstBadReason = "AEAD authentication failed"
					}
					lineBad = true
				}
			}
		}

		if !lineBad {
			report.Verified++
		}

		// Advance chain state.
		prevComputedHMAC = audithmac.Of(chainMACKey, lineBytes)
		prevSeq = hdr.Seq
	}
	if err := scanner.Err(); err != nil {
		return ChainReport{}, fmt.Errorf("audit: read log: %w", err)
	}

	return report, nil
}

// checkFirstLine validates the first line of a log: seq 1 with a zero prev_hmac,
// or a later seq that a prune checkpoint beside the log vouches for (see
// Checkpoint). It returns the reason the line is bad, or "".
func checkFirstLine(path string, macKey []byte, hdr chainHeader, report *ChainReport) string {
	if hdr.Seq == 1 {
		if hdr.PrevHMAC != strings.Repeat("0", 32) {
			return "first line prev_hmac must be 32 zeros"
		}
		return ""
	}
	if hdr.Seq < 1 {
		return fmt.Sprintf("first line seq=%d, want 1", hdr.Seq)
	}
	cp, err := ReadCheckpoint(path)
	if err != nil {
		return fmt.Sprintf("first line seq=%d, want 1: %v", hdr.Seq, err)
	}
	if cp == nil {
		return fmt.Sprintf("first line seq=%d, want 1", hdr.Seq)
	}
	through, err := cp.Resolve(macKey, hdr.Seq, hdr.PrevHMAC)
	if err != nil {
		return err.Error()
	}
	report.PrunedThrough = through
	return ""
}

// openSealed decrypts an event body with the current DEK or a read key.
func openSealed(keys [][]byte, ct, nonce, hdr []byte) ([]byte, error) {
	var err error
	for _, k := range keys {
		var pt []byte
		if pt, err = envelope.Open(envelope.XChaCha20Poly1305, k, ct, nonce, hdr); err == nil {
			return pt, nil
		}
	}
	if err == nil {
		err = errors.New("audit: no key to open event")
	}
	return nil, err
}
