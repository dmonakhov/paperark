package main

import (
	"bytes"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/dmonakhov/paperark/internal/doc"
	"github.com/dmonakhov/paperark/internal/shard"
)

// The coreutils-only recovery must work across MANY groups: with the group field zero-padded, a plain
// lexical `sort` orders the data shards (group then index) = content order, even past 10 groups where
// "G1 < G10 < G2" would otherwise scramble the file. Builds an 11-group document and reconstructs it
// with the exact bash pipeline. Regression for the format change that made bash recovery simple.
func TestBashRecoverMultiGroup(t *testing.T) {
	if _, err := exec.LookPath("base32"); err != nil {
		t.Skip("base32 not installed")
	}
	blob := make([]byte, 280000)
	rand.New(rand.NewSource(3)).Read(blob)
	d, err := doc.Build(blob, doc.Params{Name: "mg.bin", PayloadSize: 160, LossFrac: 0.34})
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Groups) < 11 {
		t.Fatalf("want >=11 groups to exercise cross-group sort, got %d", len(d.Groups))
	}
	var lines []string
	for _, s := range d.Shards {
		l, err := s.Encode()
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, l)
	}
	got, err := bashReconstruct(lines, d.DocID, len(blob))
	if err != nil {
		t.Fatalf("bash reconstruct: %v", err)
	}
	if !bytes.Equal(got, blob) {
		t.Fatalf("bash recovery mismatch across %d groups: got %d bytes, want %d", len(d.Groups), len(got), len(blob))
	}

	// The metadata shard is the distinct type M, excluded from content by `grep :D` whether present or
	// not, and LEN comes from the footer - so losing the metadata page must NOT break bash recovery.
	// Drop the M shard's line and confirm the file still reconstructs byte-for-byte.
	var noMeta []string
	for _, s := range d.Shards {
		if s.Type == shard.Metadata {
			continue
		}
		l, err := s.Encode()
		if err != nil {
			t.Fatal(err)
		}
		noMeta = append(noMeta, l)
	}
	if len(noMeta) != len(lines)-1 {
		t.Fatalf("expected to drop exactly the metadata shard, dropped %d", len(lines)-len(noMeta))
	}
	got, err = bashReconstruct(noMeta, d.DocID, len(blob))
	if err != nil {
		t.Fatalf("bash reconstruct without metadata shard: %v", err)
	}
	if !bytes.Equal(got, blob) {
		t.Fatalf("bash recovery without the metadata shard mismatch: got %d bytes, want %d", len(got), len(blob))
	}
}

// readPassFile must strip ONLY the trailing line terminator - never internal or trailing spaces or
// case - so a passphrase from a file is byte-identical to the same one typed, and a non-canonical
// mnemonic in a file is still caught downstream rather than silently normalized.
func TestReadPassFile(t *testing.T) {
	dir := t.TempDir()
	cases := []struct{ content, want string }{
		{"mnemonic\n", "mnemonic"},
		{"mnemonic\r\n", "mnemonic"},
		{"mnemonic", "mnemonic"},
		{"mnemonic\n\n", "mnemonic"},
		{"a b c", "a b c"},         // internal spaces preserved
		{"trail   \n", "trail   "}, // trailing spaces preserved (NOT normalized away)
		{"UP CASE\n", "UP CASE"},   // case preserved
	}
	for _, c := range cases {
		p := filepath.Join(dir, "pp")
		if err := os.WriteFile(p, []byte(c.content), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := readPassFile(p)
		if err != nil || got != c.want {
			t.Errorf("readPassFile(%q) = %q, %v; want %q", c.content, got, err, c.want)
		}
	}
}

// The self-test gate must trip on the fraction of TOTAL codes missed, not merely on "did it
// reconstruct" - parity would otherwise silently mask a marginally-decodable artifact.
func TestSelfTestMissGate(t *testing.T) {
	blob := make([]byte, 8000)
	rand.New(rand.NewSource(1)).Read(blob)
	d, err := doc.Build(blob, doc.Params{Name: "t", PayloadSize: 196, LossFrac: 0.34})
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, s := range d.Shards {
		l, err := s.Encode()
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, l)
	}
	total := len(d.Shards)

	// full set: 0 missed -> passes the gate
	if err := verifyReconstruct("test", lines, d.DocID, blob, total, d.M, true); err != nil {
		t.Fatalf("full set should pass the gate: %v", err)
	}

	// drop just over 5% of the TOTAL codes: still reconstructs (>= K present) but must FAIL the gate
	drop := int(maxMissFrac*float64(total)) + 2
	if drop >= d.M {
		t.Fatalf("can't exceed the miss budget (%d) without breaking reconstruction (M=%d)", drop, d.M)
	}
	short := lines[drop:] // removes `drop` codes (incl. the metadata shard, which RS rebuilds)
	if err := verifyReconstruct("test", short, d.DocID, blob, total, d.M, true); err == nil {
		t.Fatalf("missing %d of %d codes (>5%%) should FAIL the gate but passed", drop, total)
	}
	// the same shortfall as an advisory must NOT return an error
	if err := verifyReconstruct("test", short, d.DocID, blob, total, d.M, false); err != nil {
		t.Fatalf("advisory must never return an error: %v", err)
	}
}
