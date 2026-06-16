package bip39

import (
	"encoding/hex"
	"strings"
	"testing"
)

// official BIP-39 test vectors (trezor reference), 128- and 256-bit entries
var vectors = []struct{ ent, mnemonic string }{
	{"00000000000000000000000000000000",
		"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"},
	{"7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
		"legal winner thank year wave sausage worth useful legal winner thank yellow"},
	{"80808080808080808080808080808080",
		"letter advice cage absurd amount doctor acoustic avoid letter advice cage above"},
	{"ffffffffffffffffffffffffffffffff",
		"zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong"},
	{"9e885d952ad362caeb4efe34a8e91bd2",
		"ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic"},
	{"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
		"zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote"},
}

func TestOfficialVectors(t *testing.T) {
	for _, v := range vectors {
		ent, _ := hex.DecodeString(v.ent)
		got, err := FromEntropy(ent)
		if err != nil {
			t.Fatalf("%s: %v", v.ent, err)
		}
		if got != v.mnemonic {
			t.Errorf("entropy %s:\n got %s\nwant %s", v.ent, got, v.mnemonic)
		}
		if _, err := Validate(v.mnemonic); err != nil {
			t.Errorf("vector mnemonic rejected: %v", err)
		}
	}
}

func TestValidateRejects(t *testing.T) {
	good := vectors[1].mnemonic
	cases := map[string]string{
		"wrong word":   strings.Replace(good, "yellow", "zebra", 1),
		"swapped":      strings.Replace(good, "legal winner", "winner legal", 1),
		"11 words":     strings.TrimSuffix(good[strings.Index(good, " ")+1:], ""),
		"unknown word": strings.Replace(good, "legal", "lega1", 1),
	}
	for name, bad := range cases {
		if _, err := Validate(bad); err == nil {
			t.Errorf("%s accepted: %q", name, bad)
		}
	}
}

// Validate must REJECT every non-canonical form of an otherwise-valid mnemonic. Folding these instead
// of rejecting is the passphrase-mismatch disaster: the KEYFPR would be computed from the canonical
// form while the raw string actually encrypts the archive.
func TestValidateRejectsNonCanonical(t *testing.T) {
	good := "legal winner thank year wave sausage worth useful legal winner thank yellow"
	if n, err := Validate(good); err != nil || n != 12 {
		t.Fatalf("canonical mnemonic rejected: n=%d %v", n, err)
	}
	bad := map[string]string{
		"leading space":  " " + good,
		"trailing space": good + " ",
		"double space":   strings.Replace(good, "thank year", "thank  year", 1),
		"tab separator":  strings.Replace(good, "thank year", "thank\tyear", 1),
		"newline":        good + "\n",
		"uppercase word": strings.Replace(good, "legal", "Legal", 1),
		"all caps":       strings.ToUpper(good),
		"nbsp separator": strings.Replace(good, "thank year", "thank\u00a0year", 1),
	}
	for name, m := range bad {
		if _, err := Validate(m); err == nil {
			t.Errorf("%s accepted (must reject): %q", name, m)
		}
	}
}

// Whatever Validate accepts must already be byte-identical to its canonical form - the invariant that
// makes "the validated passphrase" and "the encrypted passphrase" the same string.
func TestValidateAcceptsOnlyCanonical(t *testing.T) {
	for _, v := range vectors {
		if _, err := Validate(v.mnemonic); err != nil {
			continue
		}
		canonical := strings.ToLower(strings.Join(strings.Fields(v.mnemonic), " "))
		if v.mnemonic != canonical {
			t.Errorf("Validate accepted a non-canonical string: %q", v.mnemonic)
		}
	}
}

func TestGenerateValid(t *testing.T) {
	m, err := Generate(12)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := Validate(m); err != nil || n != 12 {
		t.Fatalf("generated mnemonic invalid: %v", err)
	}
	m2, _ := Generate(12)
	if m == m2 {
		t.Error("two generations identical - entropy source broken")
	}
	if _, err := Generate(13); err == nil {
		t.Error("13 words accepted")
	}
}
