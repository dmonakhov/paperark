package xfp

import (
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

func TestRIPEMD160Vectors(t *testing.T) {
	vectors := map[string]string{
		"":                           "9c1185a5c5e9fc54612808977ee8f548b2258d31",
		"abc":                        "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc",
		"message digest":             "5d0689ef49d2fae572b881b123a85ffa21595f36",
		"abcdefghijklmnopqrstuvwxyz": "f71c27109c692c1b56bbdceb5b9d2865b3708dbc",
	}
	for in, want := range vectors {
		got := ripemd160([]byte(in))
		if fmt.Sprintf("%x", got) != want {
			t.Errorf("ripemd160(%q):\n got %x\nwant %s", in, got, want)
		}
	}
}

// official BIP-32 test vector 1: the master key of seed 000102...0f has identifier
// 3442193e1bb70916e914552172cd4e2dbc9df811 -> XFP 3442193E.
func TestBIP32Vector1(t *testing.T) {
	seed, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	got, err := FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	if got != "3442193E" {
		t.Fatalf("BIP-32 vector 1 XFP: got %s want 3442193E", got)
	}
}

// the well-known all-abandon mnemonic: every signer displays 73C5DA0A for it.
func TestAbandonMnemonic(t *testing.T) {
	m := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	got, err := FromMnemonic(m)
	if err != nil {
		t.Fatal(err)
	}
	if got != "73C5DA0A" {
		t.Fatalf("abandon XFP: got %s want 73C5DA0A", got)
	}
}

// The mnemonic IS the encryption passphrase, so FromMnemonic must REJECT non-canonical input rather
// than fold it - otherwise the printed KEYFPR describes a different string than the one that encrypts.
// This is the exact reported disaster ("ALL  ALL  ..." fingerprints as the canonical phrase but a raw
// string encrypts).
func TestFromMnemonicRejectsNonCanonical(t *testing.T) {
	good := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	if _, err := FromMnemonic(good); err != nil {
		t.Fatalf("canonical mnemonic rejected: %v", err)
	}
	bad := []string{
		"  abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", // leading
		"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about ",  // trailing
		"Abandon ABANDON abandon abandon abandon abandon abandon abandon abandon abandon abandon ABOUT",   // case
		"abandon  abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",  // double space
		strings.Repeat("ALL     ", 12), // the EXACT reported form: uppercase words, 5-space separators
		"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon", // canonical but BAD checksum
	}
	for _, m := range bad {
		if fpr, err := FromMnemonic(m); err == nil {
			t.Errorf("non-canonical/invalid mnemonic accepted (fpr=%s): %q", fpr, m)
		}
	}
}
