package layout

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"io"
	"math/rand"
	"strings"
	"testing"

	paperark "github.com/dmonakhov/paperark"
	"github.com/dmonakhov/paperark/internal/doc"
)

func archiveRender(t *testing.T) ([]byte, []byte) {
	t.Helper()
	r := rand.New(rand.NewSource(11))
	blob := make([]byte, 1200)
	r.Read(blob)
	p := Default()
	psize, _ := p.PayloadSize()
	perPage, _ := PerPage(p)
	d, err := doc.Build(blob, doc.Params{Name: "main.bin", PayloadSize: psize, LossFrac: 0.34, FillTo: perPage})
	if err != nil {
		t.Fatal(err)
	}
	pdfBytes, err := Render(d, p, Options{DecoderSrc: paperark.ArkrecSource, Comment: "test comment line"})
	if err != nil {
		t.Fatalf("Render with appendix: %v", err)
	}
	return pdfBytes, blob
}

func TestAppendixDeterministic(t *testing.T) {
	a, _ := archiveRender(t)
	b, _ := archiveRender(t)
	if !bytes.Equal(a, b) {
		t.Fatal("two archive renders differ")
	}
}

func TestListingCheckRule(t *testing.T) {
	for _, hexW := range []int{4, 8} {
		if got := lineCheck("int main(void)  ", hexW); got != lineCheck("int main(void)", hexW) {
			t.Fatalf("hexW=%d: trailing-space stripping broken", hexW)
		}
		if lineCheck("a", hexW) == lineCheck("b", hexW) {
			t.Fatalf("hexW=%d: check does not discriminate", hexW)
		}
	}
	// Appendix A prints 4 hex digits (low 16 bits), Appendix B the full 8.
	if len(lineCheck("x", 4)) != 4 || len(lineCheck("x", 8)) != 8 {
		t.Fatal("check width not honored")
	}
}

// TestBase64SectionRoundTrip proves Appendix B is sufficient on its own: joining its lines,
// base64-decoding and gunzipping must reproduce the exact embedded arkrec.c.
func TestBase64SectionRoundTrip(t *testing.T) {
	sections, err := appendixSections(paperark.ArkrecSource, Default())
	if err != nil {
		t.Fatal(err)
	}
	if len(sections) != 2 {
		t.Fatalf("want 2 sections, got %d", len(sections))
	}
	joined := strings.Join(sections[1].lines, "")
	gz, err := base64.StdEncoding.DecodeString(joined)
	if err != nil {
		t.Fatalf("base64: %v", err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatalf("gunzip: %v", err)
	}
	src, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(src, paperark.ArkrecSource) {
		t.Fatal("appendix B does not reproduce arkrec.c")
	}
	// source section must carry every line of the decoder
	if len(sections[0].lines) != strings.Count(strings.TrimRight(string(paperark.ArkrecSource), "\n"), "\n")+1 {
		t.Fatal("appendix A line count mismatch")
	}
}
