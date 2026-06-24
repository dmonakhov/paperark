// Package shard implements the PA1 on-paper shard line format:
//
//	PA1:<DOCID>:G<GRP>.<GRPCNT>:<TYPE><IDX>.<CNT>:<CRC32>:<BASE32-PAYLOAD>
//
// A document is split into GRPCNT independent Reed-Solomon groups of at most 255 shards each
// (GF(256) limit); GRP is this shard's 1-based group. Single-group documents use G1.1.
//
// One line per QR code. The charset is restricted to scanner-safe characters (A-Z 0-9 - . :) so any
// QR reader in any era returns clean text, and parsing is case-insensitive (HID Caps Lock immunity).
// CRC-32 covers the canonical header prefix AND the payload bytes, so a mangled index or type is
// detected exactly like payload damage; any CRC failure turns the shard into a located erasure.
package shard

import (
	"crypto/sha256"
	"encoding/base32"
	"fmt"
	"hash/crc32"
	"strings"
)

const Magic = "PA1"

type Type byte

const (
	Data     Type = 'D'
	Parity   Type = 'P'
	Metadata Type = 'M' // the metadata block; for Reed-Solomon it is data slot 1 of group 1, but the
	// distinct letter lets a recovery tool tell metadata from file content by type alone (no
	// positional skip): file content is exactly the :D shards, the metadata is the :M shard.
)

// b32 is RFC 4648 standard Base32, no padding, uppercase (A-Z 2-7: inside the QR alphanumeric set).
var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

type Shard struct {
	DocID   string // 8 uppercase hex chars, see DocID()
	Grp     int    // 1-based Reed-Solomon group
	GrpCnt  int    // total groups in the document
	Type    Type   // Data, Parity, or Metadata
	Idx     int    // 1-based within type, within the group
	Cnt     int    // total shards of this type in the group
	Payload []byte
}

// DocID returns the document id for a blob: first 8 uppercase hex chars of its SHA-256. The recovered
// file self-verifies: `sha256sum` output must start (case-folded) with the id stamped on every sheet.
func DocID(blob []byte) string {
	return strings.ToUpper(fmt.Sprintf("%x", sha256.Sum256(blob))[:8])
}

// prefix returns the canonical header prefix "PA1:<DOCID>:G<GRP>.<NGRP>:<T><IDX>.<CNT>:" with GRP
// zero-padded to the width of NGRP and IDX zero-padded to the width of CNT. The zero-padding makes a
// plain lexical `sort` order shards by (group, index) = content order, so a coreutils-only recovery
// needs no awk and no metadata-skip - the file content is exactly the :D shards (the metadata is a
// separate type :M): `grep ...:D | sort -u | cut -d: -f6 | base32 -d`.
func (s Shard) prefix() string {
	gw := len(fmt.Sprintf("%d", s.GrpCnt))
	w := len(fmt.Sprintf("%d", s.Cnt))
	return fmt.Sprintf("%s:%s:G%0*d.%d:%c%0*d.%d:", Magic, s.DocID, gw, s.Grp, s.GrpCnt, s.Type, w, s.Idx, s.Cnt)
}

func (s Shard) crc() uint32 {
	h := crc32.NewIEEE()
	h.Write([]byte(s.prefix()))
	h.Write(s.Payload)
	return h.Sum32()
}

func (s Shard) validate() error {
	if len(s.DocID) != 8 || s.DocID != strings.ToUpper(s.DocID) || strings.Trim(s.DocID, "0123456789ABCDEF") != "" {
		return fmt.Errorf("shard: bad DocID %q", s.DocID)
	}
	if s.Type != Data && s.Type != Parity && s.Type != Metadata {
		return fmt.Errorf("shard: bad type %q", s.Type)
	}
	if s.Grp < 1 || s.GrpCnt < 1 || s.Grp > s.GrpCnt || s.GrpCnt > 99 {
		return fmt.Errorf("shard: bad group %d.%d", s.Grp, s.GrpCnt)
	}
	if s.Cnt < 1 || s.Idx < 1 || s.Idx > s.Cnt {
		return fmt.Errorf("shard: bad index %d.%d", s.Idx, s.Cnt)
	}
	if len(s.Payload) == 0 {
		return fmt.Errorf("shard: empty payload")
	}
	return nil
}

// Encode returns the canonical single-line form of the shard.
func (s Shard) Encode() (string, error) {
	if err := s.validate(); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s%08X:%s", s.prefix(), s.crc(), b32.EncodeToString(s.Payload)), nil
}

// Parse decodes one scanned line. The line is case-folded first, and everything before the magic
// (scanner AIM/Code-ID prefixes, stray characters) is skipped. Any malformed field, bad Base32, or
// CRC mismatch is an error: the caller treats the shard as missing (a located erasure).
func Parse(line string) (Shard, error) {
	u := strings.ToUpper(strings.TrimSpace(line))
	at := strings.Index(u, Magic+":")
	if at < 0 {
		return Shard{}, fmt.Errorf("shard: no %s magic in line", Magic)
	}
	f := strings.Split(u[at:], ":")
	if len(f) != 6 {
		return Shard{}, fmt.Errorf("shard: want 6 fields, got %d", len(f))
	}
	var s Shard
	s.DocID = f[1]
	if _, err := fmt.Sscanf(f[2], "G%d.%d", &s.Grp, &s.GrpCnt); err != nil {
		return Shard{}, fmt.Errorf("shard: bad group field %q: %v", f[2], err)
	}
	if len(f[3]) < 4 { // T, idx, '.', cnt
		return Shard{}, fmt.Errorf("shard: short index field %q", f[3])
	}
	s.Type = Type(f[3][0])
	if _, err := fmt.Sscanf(f[3][1:], "%d.%d", &s.Idx, &s.Cnt); err != nil {
		return Shard{}, fmt.Errorf("shard: bad index field %q: %v", f[3], err)
	}
	var crc uint32
	if _, err := fmt.Sscanf(f[4], "%08X", &crc); err != nil || len(f[4]) != 8 {
		return Shard{}, fmt.Errorf("shard: bad CRC field %q", f[4])
	}
	payload, err := b32.DecodeString(f[5])
	if err != nil {
		return Shard{}, fmt.Errorf("shard: bad Base32: %v", err)
	}
	s.Payload = payload
	if err := s.validate(); err != nil {
		return Shard{}, err
	}
	if got := s.crc(); got != crc {
		return Shard{}, fmt.Errorf("shard: CRC mismatch: line %08X, computed %08X", crc, got)
	}
	return s, nil
}
