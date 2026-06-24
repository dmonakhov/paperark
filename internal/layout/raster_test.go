package layout

import (
	"bytes"
	"math/rand"
	"strings"
	"testing"

	"github.com/dmonakhov/paperark/internal/doc"
	"github.com/dmonakhov/paperark/internal/qr"
)

// RenderRasters + embedded decode must round-trip: the rendered pages decode back to the input. This
// is the engine behind the encode self-test.
func TestRenderRastersRoundTrip(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	blob := make([]byte, 6000) // multi-page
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
	d, err := doc.Build(blob, doc.Params{Name: "raster.bin", PayloadSize: psize, LossFrac: 0.34, FillTo: perPage})
	if err != nil {
		t.Fatal(err)
	}
	pages, err := RenderRasters(d, p, 8)
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) < 2 {
		t.Fatalf("want a multi-page doc, got %d page(s)", len(pages))
	}
	var lines []string
	for _, pg := range pages {
		l, err := qr.DecodeImage(pg)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, l...)
	}
	shards, _ := doc.ParseLines(strings.NewReader(strings.Join(lines, "\n")))
	got, _, err := doc.Assemble(shards)
	if err != nil {
		t.Fatalf("assemble from rendered pages: %v", err)
	}
	if !bytes.Equal(got, blob) {
		t.Fatal("round-trip mismatch: rendered pages did not reconstruct the input")
	}
}
