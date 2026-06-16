package qr

import (
	"image"
	"os"
	"strings"
	"testing"

	"github.com/makiuchi-d/gozxing"
	mqr "github.com/makiuchi-d/gozxing/multi/qrcode"
)

func pa1Lines(t *testing.T, path string) []string {
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	lines, err := DecodeImageReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, s := range lines {
		if strings.HasPrefix(s, "PA1:") {
			out = append(out, s)
		}
	}
	return out
}

// multiOnlyCount decodes path with just the whole-image multi-reader (tier 1), to confirm the
// registration tier (tier 2) of DecodeImage adds codes on a real scan.
func multiOnlyCount(t *testing.T, path string) int {
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	img, _, err := image.Decode(f)
	if err != nil {
		t.Fatal(err)
	}
	bmp, err := gozxing.NewBinaryBitmapFromImage(toGray(img))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	if res, err := mqr.NewQRCodeMultiReader().DecodeMultiple(bmp, decodeHints); err == nil {
		for _, r := range res {
			if strings.HasPrefix(r.GetText(), "PA1:") {
				n++
			}
		}
	}
	return n
}

// Regression for the union pipeline on a REAL 300 DPI scan (testdata/, V13 sweep, 24 codes, K=8).
// The built-in decoder must recover at least K codes so a single page restores without external tools,
// and the registration tier must not regress below the bare multi-reader.
func TestDecodeRealScan300dpi(t *testing.T) {
	const path = "testdata/scan-v13-300dpi.jpg"
	union := len(pa1Lines(t, path))
	multi := multiOnlyCount(t, path)
	t.Logf("300 DPI: multi-reader=%d, union=%d (gain +%d) of 24, K=8", multi, union, union-multi)
	if union < 8 {
		t.Fatalf("300 DPI scan: built-in decoded %d codes, want >= 8 (K) to restore unaided", union)
	}
	if union < multi {
		t.Fatalf("union (%d) regressed below multi-reader (%d)", union, multi)
	}
}

// Documents the known low-DPI limit: at 200 DPI the built-in decoder is insufficient (this is why the
// restore command falls back to zbar). Not a hard assertion - it records the yield for the corpus.
func TestDecodeRealScan200dpi(t *testing.T) {
	n := len(pa1Lines(t, "testdata/scan-v13-200dpi.jpg"))
	t.Logf("built-in union decoded %d/24 codes at 200 DPI (zbar fallback expected to cover this)", n)
}
