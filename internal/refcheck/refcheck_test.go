// Package ref holds the printed C89 reference decoder and its equivalence tests: arkrec.c must
// restore byte-identically to the Go implementation, including through erasure recovery - this is
// the golden vector for the whole on-paper format.
package refcheck

import (
	"bytes"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dmonakhov/paperark/internal/doc"
	"github.com/dmonakhov/paperark/internal/shard"
)

func buildArkrec(t *testing.T) string {
	t.Helper()
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no cc available")
	}
	bin := filepath.Join(t.TempDir(), "arkrec")
	out, err := exec.Command(cc, "-ansi", "-pedantic", "-O2", "-o", bin, "../../ref/arkrec.c").CombinedOutput()
	if err != nil {
		t.Fatalf("cc: %v\n%s", err, out)
	}
	if len(bytes.TrimSpace(out)) != 0 {
		t.Fatalf("cc -ansi -pedantic warnings (must be silent):\n%s", out)
	}
	return bin
}

func testDoc(t *testing.T) (*doc.Document, []byte, []string) {
	t.Helper()
	r := rand.New(rand.NewSource(99))
	blob := make([]byte, 2000)
	r.Read(blob)
	d, err := doc.Build(blob, doc.Params{Name: "ref.bin", PayloadSize: 200, LossFrac: 0.34, Container: "7z-aes256"})
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, s := range d.Shards {
		line, err := s.Encode()
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, line)
	}
	return d, blob, lines // K=11 M=6
}

func runArkrec(t *testing.T, bin string, lines []string) ([]byte, string, error) {
	t.Helper()
	dir := t.TempDir()
	in := filepath.Join(dir, "lines.txt")
	out := filepath.Join(dir, "out.bin")
	if err := os.WriteFile(in, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	msg, err := exec.Command(bin, out, in).CombinedOutput()
	blob, _ := os.ReadFile(out)
	return blob, string(msg), err
}

func TestArkrecCleanSet(t *testing.T) {
	bin := buildArkrec(t)
	_, blob, lines := testDoc(t)
	got, msg, err := runArkrec(t, bin, lines)
	if err != nil {
		t.Fatalf("arkrec: %v\n%s", err, msg)
	}
	if !bytes.Equal(got, blob) {
		t.Fatal("clean set: output differs from original")
	}
	if !strings.Contains(msg, "7z x") {
		t.Errorf("missing 7z container hint:\n%s", msg)
	}
}

// TestArkrecErasureEquivalence is THE format golden: damage the set (drop the metadata shard,
// more data shards, parity, and corrupt one line), then require arkrec.c and the Go pipeline to
// produce byte-identical restores. This locks the RS matrix convention across implementations.
func TestArkrecErasureEquivalence(t *testing.T) {
	bin := buildArkrec(t)
	_, blob, lines := testDoc(t) // shards: D1..D11 then P1..P6
	var damaged []string
	for i, l := range lines {
		switch i {
		case 0, 3, 7, 12: // drop D1 (metadata), D4, D8, P2
			continue
		case 4: // corrupt D5: flip one payload char -> CRC reject -> 4th data erasure
			damaged = append(damaged, l[:len(l)-1]+flip(l[len(l)-1]))
		default:
			damaged = append(damaged, l)
		}
	}
	damaged = append(damaged, "scanner junk", damaged[1]) // junk + duplicate

	got, msg, err := runArkrec(t, bin, damaged)
	if err != nil {
		t.Fatalf("arkrec: %v\n%s", err, msg)
	}
	for _, want := range []string{"recovered G1 D1", "recovered G1 D4", "recovered G1 D5", "recovered G1 D8"} {
		if !strings.Contains(msg, want) {
			t.Errorf("missing %q in report:\n%s", want, msg)
		}
	}

	shards, _ := doc.ParseLines(strings.NewReader(strings.Join(damaged, "\n")))
	goGot, _, err := doc.Assemble(shards)
	if err != nil {
		t.Fatalf("go Assemble: %v", err)
	}
	if !bytes.Equal(got, goGot) || !bytes.Equal(got, blob) {
		t.Fatal("arkrec.c and Go restores are not byte-identical")
	}
	if shard.DocID(got) != shard.DocID(blob) {
		t.Fatal("DocID mismatch")
	}
}

func TestArkrecTooFewShards(t *testing.T) {
	bin := buildArkrec(t)
	_, _, lines := testDoc(t)
	_, msg, err := runArkrec(t, bin, lines[:10]) // 10 < K=11
	if err == nil {
		t.Fatalf("10 shards accepted:\n%s", msg)
	}
	if !strings.Contains(msg, "D") || !strings.Contains(msg, "Missing data") {
		t.Errorf("unhelpful failure report:\n%s", msg)
	}
}

func flip(c byte) string {
	if c == 'A' {
		return "B"
	}
	return "A"
}
