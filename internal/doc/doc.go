// Package doc assembles a blob into a full shard set (metadata + data + parity) and back.
//
// Geometry: every shard payload is exactly P bytes. The document is split into up to 99
// independent Reed-Solomon GROUPS of at most 255 shards each (the GF(256) limit). Data chunk 0
// is the metadata block - group 1, data slot 1, carried as the distinct shard type M (for RS it is
// an ordinary data shard; the M letter lets a recovery tool separate it from file content); the
// blob fills the remaining data shards of
// group 1, then group 2, and so on (contiguous slices). Each group carries its own parity at the
// requested loss fraction, so within EVERY group any K_g of its N_g shards recover that slice;
// the layout package interleaves groups across pages, which turns the per-group budgets into an
// exact whole-page loss guarantee. With f < 0.5 every group holds more data than parity, so a
// recoverable group always contains at least one data shard - which geometry inference needs. f is
// capped at 0.5 (M = K, the 1:1 maximum): beyond it a group could survive as parity-only, whose K is
// not inferable; even at exactly 0.5 that corner exists but round-robin interleaving makes losing all
// of a group's data shards while keeping its parity vanishingly unlikely.
package doc

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"math"
	"strings"

	"github.com/dmonakhov/paperark/internal/rs"
	"github.com/dmonakhov/paperark/internal/shard"
)

type Params struct {
	Name        string  // stored in metadata, ASCII
	PayloadSize int     // P: bytes per shard payload
	LossFrac    float64 // survivable fraction of lost shards, e.g. 0.33
	Container   string  // "" for raw, "7z-aes256" when the blob is an encrypted container
	KeyFPR      string  // optional BIP-32 fingerprint of the encryption passphrase (8 hex chars)
	FillTo      int     // round K+M up to a multiple of this (codes per page) with EXTRA PARITY,
	// so a partially empty last page becomes free redundancy instead of blank paper; 0 = off
}

type Meta struct {
	Name      string
	Len       int    // original blob length
	SHA256    string // full lowercase hex of the blob
	K, M      int
	Container string
	KeyFPR    string
}

// GroupGeom is one group's shard counts.
type GroupGeom struct{ K, M int }

type Document struct {
	DocID  string
	K, M   int // totals across groups
	Groups []GroupGeom
	Meta   Meta
	Shards []shard.Shard // group 1 data, group 1 parity, group 2 data, ...
}

const minPayload = 160 // metadata block must fit

// ErasureCount returns M for K data shards at loss fraction f: ceil(K*f/(1-f)).
func ErasureCount(k int, f float64) int {
	return int(math.Ceil(float64(k) * f / (1 - f)))
}

// fitName shortens name to at most max bytes, preserving the file extension and marking the cut with
// '~' so a shortened name is obvious (e.g. "very-long-name.tar.gz" -> "very-l~.gz"). Used only for the
// advisory NAME in the metadata block when the full name would overflow one payload.
func fitName(name string, max int) string {
	if max < 1 {
		return ""
	}
	if len(name) <= max {
		return name
	}
	ext := ""
	if i := strings.LastIndexByte(name, '.'); i > 0 {
		ext = name[i:]
	}
	if len(ext)+1 < max { // room for at least one base char, the '~', and the extension
		return name[:max-len(ext)-1] + "~" + ext
	}
	return name[:max-1] + "~"
}

func (m Meta) encode() []byte {
	s := fmt.Sprintf("PAPERARK 1\nNAME %s\nLEN %d\nSHA256 %s\nGEOM K=%d M=%d\n",
		m.Name, m.Len, m.SHA256, m.K, m.M)
	if m.Container != "" {
		s += fmt.Sprintf("CONTAINER %s\n", m.Container)
	}
	if m.KeyFPR != "" {
		s += fmt.Sprintf("KEYFPR %s\n", m.KeyFPR)
	}
	return []byte(s)
}

func parseMeta(b []byte) (Meta, error) {
	var m Meta
	sc := bufio.NewScanner(bytes.NewReader(bytes.TrimRight(b, "\x00")))
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "PAPERARK 1":
		case strings.HasPrefix(line, "NAME "):
			m.Name = line[5:]
		case strings.HasPrefix(line, "LEN "):
			fmt.Sscanf(line, "LEN %d", &m.Len)
		case strings.HasPrefix(line, "SHA256 "):
			m.SHA256 = line[7:]
		case strings.HasPrefix(line, "GEOM "):
			fmt.Sscanf(line, "GEOM K=%d M=%d", &m.K, &m.M)
		case strings.HasPrefix(line, "CONTAINER "):
			m.Container = line[10:]
		case strings.HasPrefix(line, "KEYFPR "):
			m.KeyFPR = line[7:]
		}
	}
	if m.Len == 0 || len(m.SHA256) != 64 || m.K == 0 {
		return m, fmt.Errorf("doc: bad metadata block")
	}
	return m, nil
}

// Build splits blob into the full shard set.
func Build(blob []byte, prm Params) (*Document, error) {
	if len(blob) == 0 {
		return nil, fmt.Errorf("doc: empty input")
	}
	if prm.PayloadSize < minPayload {
		return nil, fmt.Errorf("doc: payload size %d < minimum %d", prm.PayloadSize, minPayload)
	}
	if prm.LossFrac < 0 || prm.LossFrac > 0.5 {
		return nil, fmt.Errorf("doc: loss fraction %.2f outside [0, 0.5]", prm.LossFrac)
	}
	if strings.ContainsAny(prm.Name, "\n\x00") || !isASCII(prm.Name) {
		return nil, fmt.Errorf("doc: name must be ASCII without newlines")
	}
	p := prm.PayloadSize
	dTotal := 1 + (len(blob)+p-1)/p // metadata chunk + blob chunks

	// per-group data capacity such that k + ErasureCount(k) <= 255
	kCap := int(float64(rs.MaxShards) * (1 - prm.LossFrac))
	for kCap > 1 && kCap+ErasureCount(kCap, prm.LossFrac) > rs.MaxShards {
		kCap--
	}
	ng := (dTotal + kCap - 1) / kCap
	if ng > 99 {
		return nil, fmt.Errorf("doc: input needs %d groups (max 99): too large for payload size %d at loss %.2f",
			ng, p, prm.LossFrac)
	}
	groups := make([]GroupGeom, ng)
	base, rem := dTotal/ng, dTotal%ng
	for g := range groups {
		groups[g].K = base
		if g < rem {
			groups[g].K++
		}
		groups[g].M = ErasureCount(groups[g].K, prm.LossFrac)
	}
	if prm.FillTo > 0 { // fill the last page with extra parity, spread round-robin over groups
		total := 0
		for _, gg := range groups {
			total += gg.K + gg.M
		}
		if rem := total % prm.FillTo; rem != 0 {
			extra := prm.FillTo - rem
			for i := 0; extra > 0; i++ {
				g := i % ng
				if groups[g].K+groups[g].M < rs.MaxShards {
					groups[g].M++
					extra--
				} else if func() bool { // all groups full?
					for _, gg := range groups {
						if gg.K+gg.M < rs.MaxShards {
							return false
						}
					}
					return true
				}() {
					break
				}
			}
		}
	}
	kTot, mTot := 0, 0
	for _, gg := range groups {
		kTot += gg.K
		mTot += gg.M
	}

	meta := Meta{Name: prm.Name, Len: len(blob), SHA256: fmt.Sprintf("%x", sha256.Sum256(blob)),
		K: kTot, M: mTot, Container: prm.Container, KeyFPR: prm.KeyFPR}
	// The metadata block must fit one payload. Every field except NAME is fixed-size, so an overflow can
	// only be a long file name. NAME is advisory (the default restore filename) and does not affect
	// integrity (LEN/SHA256/DOCID), so truncate it to fit rather than reject the backup. The caller
	// compares d.Meta.Name with the requested name and warns when it was shortened.
	if over := len(meta.encode()) - p; over > 0 {
		meta.Name = fitName(prm.Name, len(prm.Name)-over)
	}
	mb := meta.encode()
	if len(mb) > p {
		// Unreachable for p >= minPayload (fixed fields alone are well under it); guard anyway.
		return nil, fmt.Errorf("doc: metadata block %d bytes exceeds payload size %d", len(mb), p)
	}

	chunks := make([][]byte, dTotal)
	chunks[0] = pad(mb, p)
	for i := 1; i < dTotal; i++ {
		lo := (i - 1) * p
		hi := lo + p
		if hi > len(blob) {
			hi = len(blob)
		}
		chunks[i] = pad(blob[lo:hi], p)
	}

	d := &Document{DocID: shard.DocID(blob), K: kTot, M: mTot, Groups: groups, Meta: meta}
	at := 0
	for g, gg := range groups {
		data := chunks[at : at+gg.K]
		at += gg.K
		parity, err := rs.Encode(data, gg.M)
		if err != nil {
			return nil, err
		}
		for i, payload := range data {
			typ := shard.Data
			if g == 0 && i == 0 { // group 1, data slot 1 is the metadata block
				typ = shard.Metadata
			}
			d.Shards = append(d.Shards, shard.Shard{DocID: d.DocID, Grp: g + 1, GrpCnt: ng,
				Type: typ, Idx: i + 1, Cnt: gg.K, Payload: payload})
		}
		for i, payload := range parity {
			d.Shards = append(d.Shards, shard.Shard{DocID: d.DocID, Grp: g + 1, GrpCnt: ng,
				Type: shard.Parity, Idx: i + 1, Cnt: gg.M, Payload: payload})
		}
	}
	return d, nil
}

func pad(b []byte, n int) []byte {
	out := make([]byte, n)
	copy(out, b)
	return out
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// ParseLines reads scanned lines (any order, duplicates fine, junk tolerated) and returns the
// CRC-valid deduplicated shards plus per-line errors for reporting. A duplicate with a DIFFERENT
// valid payload is an error (CRC collision or mixed incompatible sets).
func ParseLines(r io.Reader) ([]shard.Shard, []error) {
	type key struct {
		id  string
		grp int
		typ shard.Type
		idx int
	}
	seen := map[key]shard.Shard{}
	var order []key
	var errs []error
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 64*1024)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		s, err := shard.Parse(line)
		if err != nil {
			errs = append(errs, fmt.Errorf("line %d: %w", n, err))
			continue
		}
		kk := key{s.DocID, s.Grp, s.Type, s.Idx}
		if prev, ok := seen[kk]; ok {
			if !bytes.Equal(prev.Payload, s.Payload) {
				errs = append(errs, fmt.Errorf("line %d: conflicting duplicate G%d %s%d", n, s.Grp, string(s.Type), s.Idx))
			}
			continue
		}
		seen[kk] = s
		order = append(order, kk)
	}
	out := make([]shard.Shard, 0, len(order))
	for _, kk := range order {
		out = append(out, seen[kk])
	}
	return out, errs
}

// Assemble reconstructs the blob from any sufficient shard subset of ONE document: every group
// must hold at least K_g CRC-valid shards.
func Assemble(shards []shard.Shard) ([]byte, Meta, error) {
	var meta Meta
	if len(shards) == 0 {
		return nil, meta, fmt.Errorf("doc: no shards")
	}
	docID, ng, psize := shards[0].DocID, shards[0].GrpCnt, 0
	byGroup := make([][]shard.Shard, ng+1)
	for _, s := range shards {
		if s.DocID != docID {
			return nil, meta, fmt.Errorf("doc: mixed documents %s and %s - split the input", docID, s.DocID)
		}
		if s.GrpCnt != ng {
			return nil, meta, fmt.Errorf("doc: inconsistent group counts %d and %d", ng, s.GrpCnt)
		}
		if psize == 0 {
			psize = len(s.Payload)
		} else if len(s.Payload) != psize {
			return nil, meta, fmt.Errorf("doc: inconsistent payload sizes %d and %d", psize, len(s.Payload))
		}
		byGroup[s.Grp] = append(byGroup[s.Grp], s)
	}

	var blob []byte
	kTot := 0
	for g := 1; g <= ng; g++ {
		gs := byGroup[g]
		if len(gs) == 0 {
			return nil, meta, fmt.Errorf("doc: group %d of %d entirely missing - scan more codes", g, ng)
		}
		k, m := 0, 0
		for _, s := range gs {
			switch s.Type {
			case shard.Data, shard.Metadata: // M is data slot 1 of group 1
				k = s.Cnt
			case shard.Parity:
				m = s.Cnt
			}
		}
		if k == 0 {
			return nil, meta, fmt.Errorf("doc: group %d has no data shards, cannot infer geometry", g)
		}
		arr := make([][]byte, k+m)
		have := 0
		for _, s := range gs {
			pos := s.Idx - 1
			if s.Type == shard.Parity {
				pos = k + s.Idx - 1
			}
			if pos >= len(arr) {
				return nil, meta, fmt.Errorf("doc: shard G%d %c%d out of range for K=%d M=%d", g, s.Type, s.Idx, k, m)
			}
			arr[pos] = s.Payload
			have++
		}
		if have < k {
			missing := []string{}
			for i := 0; i < k; i++ {
				if arr[i] == nil {
					t := byte('D')
					if g == 1 && i == 0 { // slot 0 of group 1 is the metadata shard
						t = 'M'
					}
					missing = append(missing, fmt.Sprintf("%c%d", t, i+1))
				}
			}
			return nil, meta, fmt.Errorf("doc: group %d has %d of %d required shards; missing data: %s",
				g, have, k, strings.Join(missing, " "))
		}
		if err := rs.Reconstruct(arr, k); err != nil {
			return nil, meta, fmt.Errorf("doc: group %d: %w", g, err)
		}
		start := 0
		if g == 1 { // group 1 data shard 1 is the metadata block
			m2, err := parseMeta(arr[0])
			if err != nil {
				return nil, meta, err
			}
			meta = m2
			start = 1
		}
		for i := start; i < k; i++ {
			blob = append(blob, arr[i]...)
		}
		kTot += k
	}
	if meta.K != kTot || meta.Len > len(blob) {
		return nil, meta, fmt.Errorf("doc: metadata geometry K=%d Len=%d inconsistent with shards K=%d",
			meta.K, meta.Len, kTot)
	}
	blob = blob[:meta.Len]

	if got := fmt.Sprintf("%x", sha256.Sum256(blob)); got != meta.SHA256 {
		return nil, meta, fmt.Errorf("doc: SHA-256 mismatch: blob %s, metadata %s", got, meta.SHA256)
	}
	if got := shard.DocID(blob); got != docID {
		return nil, meta, fmt.Errorf("doc: DocID mismatch: blob %s, shards %s", got, docID)
	}
	return blob, meta, nil
}
