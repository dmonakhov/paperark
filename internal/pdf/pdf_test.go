package pdf

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// tiny 4x4 test matrix: row 0 has a 2-run then a gap then 1; checks run-merge + y flip
func testMatrix() [][]bool {
	return [][]bool{
		{true, true, false, true},
		{false, false, false, false},
		{true, false, true, false},
		{true, true, true, true},
	}
}

func testDoc(t *testing.T) []byte {
	t.Helper()
	d := New(A4Width, A4Height)
	p := d.AddPage()
	p.Text(50, 800, 12, "paperark test sheet (parens) and \\ backslash")
	p.Rect(40, 40, 515, 760, 0.5)
	p.QR(100, 600, 2.5, testMatrix())
	p2 := d.AddPage()
	p2.Text(50, 800, 10, "page 2 of 2")
	b, err := d.Bytes()
	if err != nil {
		t.Fatalf("Bytes: %v", err)
	}
	return b
}

func TestDeterministic(t *testing.T) {
	a, b := testDoc(t), testDoc(t)
	if !bytes.Equal(a, b) {
		t.Fatal("two builds differ")
	}
}

// TestGoldenHash pins byte-identical output for the pinned Go toolchain. If a Go upgrade changes
// flate output, verify the PDF still validates, then re-pin (release gate, not a format break).
func TestGoldenHash(t *testing.T) {
	got := fmt.Sprintf("%x", sha256.Sum256(testDoc(t)))
	want := "205820c3be79fe93154d028a31bd6eaea1c3c6e0ab82c01cb3011776113c1d9b" // go1.25.8
	if got != want {
		t.Fatalf("golden hash:\n got %s\nwant %s", got, want)
	}
}

func TestNoNondeterministicMetadata(t *testing.T) {
	b := testDoc(t)
	for _, banned := range []string{"/CreationDate", "/ModDate", "/Producer", "/ID", "/Info"} {
		if bytes.Contains(b, []byte(banned)) {
			t.Errorf("output contains banned key %s", banned)
		}
	}
	if !bytes.HasPrefix(b, []byte("%PDF-1.4\n")) || !bytes.HasSuffix(b, []byte("%%EOF\n")) {
		t.Error("bad header or trailer")
	}
}

func TestXrefOffsetsValid(t *testing.T) {
	b := testDoc(t)
	s := string(b)
	at := strings.LastIndex(s, "startxref\n")
	if at < 0 {
		t.Fatal("no startxref")
	}
	var xref int
	if _, err := fmt.Sscanf(s[at:], "startxref\n%d", &xref); err != nil {
		t.Fatalf("parse startxref: %v", err)
	}
	if !strings.HasPrefix(s[xref:], "xref\n") {
		t.Fatalf("startxref %d does not point at xref table", xref)
	}
	var n int
	if _, err := fmt.Sscanf(s[xref:], "xref\n0 %d", &n); err != nil {
		t.Fatalf("parse xref count: %v", err)
	}
	lines := strings.Split(s[xref:], "\n")
	for i := 2; i <= n; i++ { // entries for objects 1..n-1 start at line 3
		var off, gen int
		var kind string
		if _, err := fmt.Sscanf(lines[i+1], "%d %d %s", &off, &gen, &kind); err != nil {
			t.Fatalf("xref line %d: %v", i, err)
		}
		objNum := i - 1
		want := fmt.Sprintf("%d 0 obj", objNum)
		if !strings.HasPrefix(s[off:], want) {
			t.Errorf("xref offset for object %d -> %q", objNum, s[off:off+12])
		}
	}
}

func TestQRStreamRunMerged(t *testing.T) {
	d := New(100, 100)
	p := d.AddPage()
	p.QR(10, 10, 2, testMatrix())
	b, err := d.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	stream := decompressFirstStream(t, b)
	want := "q 2 0 0 2 10 10 cm 0 g\n" +
		"0 3 2 1 re\n3 3 1 1 re\n" + // row 0 -> y=3: run of 2, then single
		"0 1 1 1 re\n2 1 1 1 re\n" + // row 2 -> y=1
		"0 0 4 1 re\n" + // row 3 -> y=0: full-width run
		"f Q\n"
	if stream != want {
		t.Fatalf("stream:\n got %q\nwant %q", stream, want)
	}
}

func decompressFirstStream(t *testing.T, b []byte) string {
	t.Helper()
	at := bytes.Index(b, []byte("stream\n"))
	if at < 0 {
		t.Fatal("no stream")
	}
	end := bytes.Index(b[at:], []byte("\nendstream"))
	zr, err := zlib.NewReader(bytes.NewReader(b[at+7 : at+end]))
	if err != nil {
		t.Fatalf("zlib: %v", err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("inflate: %v", err)
	}
	return string(out)
}

// TestExternalValidators runs mutool/pdfinfo/gs over the output when present (skipped otherwise),
// so CI without the tools stays green but a dev machine gets real validation.
func TestExternalValidators(t *testing.T) {
	b := testDoc(t)
	f := filepath.Join(t.TempDir(), "t.pdf")
	if err := os.WriteFile(f, b, 0o644); err != nil {
		t.Fatal(err)
	}
	checks := [][]string{
		{"mutool", "draw", "-o", "/dev/null", f},
		{"pdfinfo", f},
		{"gs", "-dNOPAUSE", "-dBATCH", "-sDEVICE=nullpage", f},
	}
	ran := 0
	for _, c := range checks {
		if _, err := exec.LookPath(c[0]); err != nil {
			continue
		}
		ran++
		if out, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil {
			t.Errorf("%s failed: %v\n%s", c[0], err, out)
		}
	}
	if ran == 0 {
		t.Skip("no external PDF tools available")
	}
}
