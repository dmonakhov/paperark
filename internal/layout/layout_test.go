package layout

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dmonakhov/paperark/internal/doc"
	"github.com/dmonakhov/paperark/internal/qr"
)

func testRender(t *testing.T, n int) ([]byte, []byte, *doc.Document) {
	t.Helper()
	r := rand.New(rand.NewSource(7))
	blob := make([]byte, n)
	r.Read(blob)
	p := Default()
	psize, err := p.PayloadSize()
	if err != nil {
		t.Fatal(err)
	}
	perPage, err := PerPage(p)
	if err != nil {
		t.Fatal(err)
	}
	d, err := doc.Build(blob, doc.Params{Name: "e2e.bin", PayloadSize: psize, LossFrac: 0.34, FillTo: perPage})
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Shards)%perPage != 0 {
		t.Fatalf("last page not filled: %d shards, %d per page", len(d.Shards), perPage)
	}
	b, err := Render(d, p, Options{})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	return b, blob, d
}

func sha(b []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func TestPayloadSizeGolden(t *testing.T) {
	// V13-Q: 352 alnum chars - 38 header = 314 -> 196 bytes, rounded DOWN to a multiple of 5 -> 195.
	// Pinned: part of the default-profile geometry.
	psize, err := Default().PayloadSize()
	if err != nil {
		t.Fatal(err)
	}
	if psize != 195 {
		t.Fatalf("default payload size: got %d want 195", psize)
	}
}

// Every payload size must be a multiple of 5 so the Base32 of a full payload is a whole number of
// 8-char groups - it then needs no '=' padding and decodes with any RFC 4648 tool (e.g. `base32 -d`)
// during a manual recovery. '=' is also outside the scanner-safe QR-alphanumeric charset.
func TestPayloadSizeBase32Friendly(t *testing.T) {
	for v := 12; v <= 16; v++ {
		p := Default()
		p.Version = v
		ps, err := p.PayloadSize()
		if err != nil {
			continue
		}
		if ps%5 != 0 {
			t.Errorf("V%d payload %d is not a multiple of 5 - base32 would need '=' padding", v, ps)
		}
		if (ps*8/5)%8 != 0 {
			t.Errorf("V%d base32 length %d is not a multiple of 8", v, ps*8/5)
		}
	}
}

func TestDeterministicRender(t *testing.T) {
	a, _, _ := testRender(t, 1500)
	b, _, _ := testRender(t, 1500)
	if !bytes.Equal(a, b) {
		t.Fatal("two renders differ")
	}
}

func TestInterleaveRoundRobin(t *testing.T) {
	r := rand.New(rand.NewSource(5))
	blob := make([]byte, 60000) // multi-group at psize 196
	r.Read(blob)
	d, err := doc.Build(blob, doc.Params{Name: "il.bin", PayloadSize: 196, LossFrac: 0.34})
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Groups) < 2 {
		t.Fatalf("want multi-group, got %d", len(d.Groups))
	}
	order := interleave(d.Shards)
	if len(order) != len(d.Shards) {
		t.Fatal("interleave dropped shards")
	}
	// any perPage-sized window must touch every group near-evenly
	perPage := 20
	for off := 0; off+perPage <= len(order); off += perPage {
		count := map[int]int{}
		for _, idx := range order[off : off+perPage] {
			count[d.Shards[idx].Grp]++
		}
		for g, c := range count {
			if c > perPage/len(d.Groups)+1 {
				t.Fatalf("page window at %d overloaded with group %d: %d shards", off, g, c)
			}
		}
	}
}

// TestEndToEndScan is the milestone test: render a real document to PDF, rasterize it at 300 DPI
// (mutool), decode every symbol with an independent decoder (zbarimg), and restore the original
// blob from the decoded text lines alone. Skipped when the tools are missing.
func TestEndToEndScan(t *testing.T) {
	for _, tool := range []string{"mutool", "zbarimg"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not available", tool)
		}
	}
	pdfBytes, blob, d := testRender(t, 1500)
	dir := t.TempDir()
	pdfPath := filepath.Join(dir, "doc.pdf")
	if err := os.WriteFile(pdfPath, pdfBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("mutool", "draw", "-r", "300", "-o", filepath.Join(dir, "p%d.png"), pdfPath).CombinedOutput()
	if err != nil {
		t.Fatalf("mutool: %v\n%s", err, out)
	}
	pages, _ := filepath.Glob(filepath.Join(dir, "p*.png"))
	var lines strings.Builder
	decoded := 0
	for _, png := range pages {
		// zbarimg exits 4 when an image holds no symbols (the cover page) - not an error here
		raw, _ := exec.Command("zbarimg", "--raw", "-q", png).Output()
		for _, l := range strings.Split(string(raw), "\n") {
			if l = strings.TrimSpace(l); l != "" {
				lines.WriteString(l + "\n")
				decoded++
			}
		}
	}
	if decoded < d.K {
		t.Fatalf("zbar decoded only %d symbols, need >= %d", decoded, d.K)
	}
	t.Logf("zbar decoded %d/%d symbols across %d page images", decoded, d.K+d.M, len(pages))

	shards, errs := doc.ParseLines(strings.NewReader(lines.String()))
	for _, e := range errs {
		t.Logf("parse: %v", e)
	}
	got, meta, err := doc.Assemble(shards)
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}
	if !bytes.Equal(got, blob) {
		t.Fatal("restored blob differs from original")
	}
	if meta.Name != "e2e.bin" {
		t.Fatalf("meta: %+v", meta)
	}
}

// TestEndToEndInternalDecoder is the same loop using the SHIPPED decoder (gozxing) instead of
// zbar: render -> mutool 300 DPI raster -> qr.DecodeImageReader -> restore. This is the
// no-external-tools restore path the static binary promises.
func TestEndToEndInternalDecoder(t *testing.T) {
	if _, err := exec.LookPath("mutool"); err != nil {
		t.Skip("mutool not available")
	}
	pdfBytes, blob, d := testRender(t, 1500)
	dir := t.TempDir()
	pdfPath := filepath.Join(dir, "doc.pdf")
	if err := os.WriteFile(pdfPath, pdfBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("mutool", "draw", "-r", "300", "-o", filepath.Join(dir, "p%d.png"), pdfPath).CombinedOutput()
	if err != nil {
		t.Fatalf("mutool: %v\n%s", err, out)
	}
	pages, _ := filepath.Glob(filepath.Join(dir, "p*.png"))
	var lines strings.Builder
	decoded := 0
	for _, png := range pages {
		f, err := os.Open(png)
		if err != nil {
			t.Fatal(err)
		}
		got, err := qr.DecodeImageReader(f)
		f.Close()
		if err != nil {
			t.Fatalf("%s: %v", png, err)
		}
		for _, l := range got {
			lines.WriteString(l + "\n")
			decoded++
		}
	}
	if decoded != d.K+d.M {
		t.Errorf("internal decoder read %d of %d symbols", decoded, d.K+d.M)
	}
	shards, _ := doc.ParseLines(strings.NewReader(lines.String()))
	got, _, err := doc.Assemble(shards)
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}
	if !bytes.Equal(got, blob) {
		t.Fatal("restored blob differs from original")
	}
	t.Logf("internal decoder: %d/%d symbols, full restore OK", decoded, d.K+d.M)
}

func TestInstructionModes(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	blob := make([]byte, 800)
	r.Read(blob)
	for mode, wantCover := range map[string]bool{"cover": true, "": true, "none": false} {
		p := Default()
		p.Instructions = mode
		psize, _ := p.PayloadSize()
		perPage, err := PerPage(p)
		if err != nil {
			t.Fatal(err)
		}
		d, err := doc.Build(blob, doc.Params{Name: "m.bin", PayloadSize: psize, LossFrac: 0.34, FillTo: perPage})
		if err != nil {
			t.Fatal(err)
		}
		b, err := Render(d, p, Options{})
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		codePages := (len(d.Shards) + perPage - 1) / perPage
		want := codePages
		if wantCover {
			want++
		}
		if got := bytes.Count(b, []byte("/Type /Page ")); got != want {
			t.Errorf("%s: %d pages, want %d (%d code pages)", mode, got, want, codePages)
		}
	}
}
