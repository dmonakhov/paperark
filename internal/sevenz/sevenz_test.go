package sevenz

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const testPass = "abandon ability able about above absent absorb abstract absurd abuse access accident"

func testPlain() []byte {
	return bytes.Repeat([]byte("paperark sevenz interop test payload 0123456789\n"), 20)
}

// zeroReader gives deterministic salt/IV for golden tests.
type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0x42
	}
	return len(p), nil
}

func TestNumberRoundTrip(t *testing.T) {
	vals := []uint64{0, 1, 0x7F, 0x80, 0x1234, 0x3FFF, 0x4000, 0xFFFFF, 1 << 30, 1<<35 + 7,
		1<<56 - 1, 1 << 56, 1<<63 + 12345, ^uint64(0)}
	for _, v := range vals {
		var b bytes.Buffer
		writeNumber(&b, v)
		got, err := readNumber(bytes.NewReader(b.Bytes()))
		if err != nil || got != v {
			t.Errorf("number %d: got %d err %v (encoded % x)", v, got, err, b.Bytes())
		}
	}
}

func TestRoundTrip(t *testing.T) {
	plain := testPlain()
	arch, err := Encrypt("secret.bin", plain, testPass, nil)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	name, got, err := Decrypt(arch, testPass)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if name != "secret.bin" || !bytes.Equal(got, plain) {
		t.Fatalf("round trip mismatch: name %q", name)
	}
}

func TestWrongPassword(t *testing.T) {
	arch, _ := Encrypt("x", testPlain(), testPass, nil)
	if _, _, err := Decrypt(arch, "wrong horse battery staple"); err == nil ||
		!strings.Contains(err.Error(), "wrong passphrase") {
		t.Fatalf("want wrong-passphrase error, got %v", err)
	}
}

// TestGoldenArchive pins the writer's byte-exact output (fixed salt/IV): KDF, cipher, and header
// serialization are all locked. A change here is a format break for the printed recovery spec.
func TestGoldenArchive(t *testing.T) {
	arch, err := Encrypt("g.bin", []byte("paperark golden plaintext, 33 b"), "GOLDEN PASS", zeroReader{})
	if err != nil {
		t.Fatal(err)
	}
	got := fmt.Sprintf("%x", sha256.Sum256(arch))
	want := "1f3e09e75b741d03e4ed063944ba7995abaacd780f03bb3ca9d310c42df6304a"
	if got != want {
		t.Fatalf("golden archive hash:\n got %s\nwant %s", got, want)
	}
}

func have7z(t *testing.T) string {
	t.Helper()
	for _, c := range []string{"7z", "7za"} {
		if p, err := exec.LookPath(c); err == nil {
			return p
		}
	}
	t.Skip("no 7z binary available")
	return ""
}

// TestInteropOursToStock: archives we write must open in stock 7-Zip with only the passphrase.
func TestInteropOursToStock(t *testing.T) {
	bin := have7z(t)
	plain := testPlain()
	arch, err := Encrypt("payload.bin", plain, testPass, nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	ap := filepath.Join(dir, "ours.7z")
	if err := os.WriteFile(ap, arch, 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bin, "t", "-p"+testPass, ap).CombinedOutput(); err != nil {
		t.Fatalf("7z t rejected our archive: %v\n%s", err, out)
	}
	if out, err := exec.Command(bin, "x", "-p"+testPass, "-o"+dir, ap).CombinedOutput(); err != nil {
		t.Fatalf("7z x failed: %v\n%s", err, out)
	}
	got, err := os.ReadFile(filepath.Join(dir, "payload.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatal("7z-extracted payload differs")
	}
	// wrong password must fail loudly in stock 7z too (CRC error)
	if _, err := exec.Command(bin, "t", "-pWRONG", ap).CombinedOutput(); err == nil {
		t.Fatal("7z t accepted wrong password")
	}
}

// TestInteropStockToOurs: read a stock-7z-created copy+AES archive (plain uncompressed header).
func TestInteropStockToOurs(t *testing.T) {
	bin := have7z(t)
	dir := t.TempDir()
	plain := testPlain()
	src := filepath.Join(dir, "stock.bin")
	if err := os.WriteFile(src, plain, 0o644); err != nil {
		t.Fatal(err)
	}
	ap := filepath.Join(dir, "stock.7z")
	out, err := exec.Command(bin, "a", "-t7z", "-m0=copy", "-mhc=off", "-p"+testPass, ap, src).CombinedOutput()
	if err != nil {
		t.Fatalf("7z a: %v\n%s", err, out)
	}
	arch, err := os.ReadFile(ap)
	if err != nil {
		t.Fatal(err)
	}
	name, got, err := Decrypt(arch, testPass)
	if err != nil {
		t.Fatalf("Decrypt of stock archive: %v", err)
	}
	if name != "stock.bin" || !bytes.Equal(got, plain) {
		t.Fatalf("stock archive mismatch: name %q", name)
	}
}
