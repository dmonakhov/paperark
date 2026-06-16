package qr

import (
	"fmt"
	"image"
	_ "image/jpeg" // restore inputs: PNG, JPEG, TIFF
	_ "image/png"
	"io"

	"github.com/makiuchi-d/gozxing"
	mqr "github.com/makiuchi-d/gozxing/multi/qrcode"
	"github.com/makiuchi-d/gozxing/qrcode"
	_ "golang.org/x/image/tiff"
)

var decodeHints = map[gozxing.DecodeHintType]interface{}{
	gozxing.DecodeHintType_TRY_HARDER: true,
}

// DecodeImage returns the text payloads of every QR symbol found in img. A page with no symbols
// (a cover sheet) returns an empty slice, not an error.
//
// gozxing's multi-reader alone is fragile on real scans: its finder-pattern grouping fails on dense,
// soft-edged pages and can return nothing even where individual codes are clearly readable. So this is
// a UNION of two passes at native resolution (calibration run 024 showed upscaling and adaptive
// pre-thresholding both HURT):
//
//	tier 1: the whole-image multi-reader (finds codes spread across the page in one shot);
//	tier 2: projection-profile REGISTRATION - dark-density column/row bands locate each code's exact
//	        box (robust to page borders and our centered grid, unlike blind division) - then each box
//	        is decoded with a single QRCodeReader using PURE_BARCODE (direct matrix read, no detector)
//	        with a TRY_HARDER fallback, over both binarizers.
//
// The two passes miss different codes; their union is the best gozxing can do (~55-67% per page at
// 300 DPI). It is still no match for zbar on marginal scans, so the restore command falls back to
// zbarimg when the built-in result is short, and low-DPI scans remain the domain of --decoder-cmd.
func DecodeImage(img image.Image) ([]string, error) {
	gray := toGray(img)
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}

	// tier 1: whole-image multi-reader
	if bmp, err := gozxing.NewBinaryBitmapFromImage(gray); err == nil {
		if res, err := mqr.NewQRCodeMultiReader().DecodeMultiple(bmp, decodeHints); err == nil {
			for _, r := range res {
				add(r.GetText())
			}
		}
	}
	// tier 2: registered per-code crops
	for _, box := range registerCells(gray) {
		if box.Dx() < 16 || box.Dy() < 16 {
			continue
		}
		if txt, ok := decodeCell(cropGray(gray, box)); ok {
			add(txt)
		}
	}
	return out, nil
}

// decodeCell decodes a single tight code crop: PURE_BARCODE first (reads the module matrix directly,
// best on an axis-aligned crop with quiet zone), then the detector path; each over the global-histogram
// and hybrid binarizers. First success wins.
func decodeCell(cell *image.Gray) (string, bool) {
	for _, pure := range []bool{true, false} {
		hints := map[gozxing.DecodeHintType]interface{}{gozxing.DecodeHintType_TRY_HARDER: true}
		if pure {
			hints[gozxing.DecodeHintType_PURE_BARCODE] = true
		}
		for _, mk := range []func(gozxing.LuminanceSource) gozxing.Binarizer{
			gozxing.NewGlobalHistgramBinarizer, gozxing.NewHybridBinarizer,
		} {
			src := gozxing.NewLuminanceSourceFromImage(cell)
			bmp, err := gozxing.NewBinaryBitmap(mk(src))
			if err != nil {
				continue
			}
			if res, err := qrcode.NewQRCodeReader().Decode(bmp, hints); err == nil {
				return res.GetText(), true
			}
		}
	}
	return "", false
}

// registerCells locates each code's bounding box from dark-density projection profiles: columns and
// rows whose dark-pixel count exceeds 20% of the row/column maximum form bands; the band intersections
// are the codes (padded for the quiet zone). This tracks our centered, margined grid and tolerates page
// borders, where blind cols x rows division does not. Returns nil on a blank page or a pathological band
// count (e.g. a text-only cover sheet), so tier 2 is skipped there.
func registerCells(g *image.Gray) []image.Rectangle {
	b := g.Bounds()
	w, h := b.Dx(), b.Dy()
	thr := otsuThreshold(g)
	colp := make([]int, w)
	rowp := make([]int, h)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			if int(g.GrayAt(b.Min.X+x, b.Min.Y+y).Y) < thr {
				colp[x]++
				rowp[y]++
			}
		}
	}
	cols := bands(colp)
	rows := bands(rowp)
	if len(cols) == 0 || len(rows) == 0 || len(cols)*len(rows) > 256 {
		return nil
	}
	boxes := make([]image.Rectangle, 0, len(cols)*len(rows))
	for _, rb := range rows {
		for _, cb := range cols {
			px := (cb[1] - cb[0]) * 6 / 100
			py := (rb[1] - rb[0]) * 6 / 100
			r := image.Rect(b.Min.X+cb[0]-px, b.Min.Y+rb[0]-py, b.Min.X+cb[1]+px, b.Min.Y+rb[1]+py)
			boxes = append(boxes, r.Intersect(b))
		}
	}
	return boxes
}

// bands returns [start,end) runs where prof exceeds 20% of its max, dropping runs narrower than a
// quarter of the widest (filters thin label/footer text from the code bands).
func bands(prof []int) [][2]int {
	mx := 0
	for _, v := range prof {
		if v > mx {
			mx = v
		}
	}
	if mx == 0 {
		return nil
	}
	thr := mx / 5
	var runs [][2]int
	start := -1
	for i, v := range prof {
		if v > thr && start < 0 {
			start = i
		} else if v <= thr && start >= 0 {
			runs = append(runs, [2]int{start, i})
			start = -1
		}
	}
	if start >= 0 {
		runs = append(runs, [2]int{start, len(prof)})
	}
	widest := 0
	for _, r := range runs {
		if r[1]-r[0] > widest {
			widest = r[1] - r[0]
		}
	}
	keep := runs[:0]
	for _, r := range runs {
		if r[1]-r[0] >= widest/4 {
			keep = append(keep, r)
		}
	}
	return keep
}

// otsuThreshold returns the global Otsu luminance threshold (dark < thr).
func otsuThreshold(g *image.Gray) int {
	b := g.Bounds()
	var hist [256]int
	for y := 0; y < b.Dy(); y++ {
		for x := 0; x < b.Dx(); x++ {
			hist[g.GrayAt(b.Min.X+x, b.Min.Y+y).Y]++
		}
	}
	total := b.Dx() * b.Dy()
	sum := 0.0
	for i, c := range hist {
		sum += float64(i * c)
	}
	sumB, wB, best, thr := 0.0, 0, 0.0, 128
	for i := 0; i < 256; i++ {
		wB += hist[i]
		if wB == 0 || wB == total {
			continue
		}
		sumB += float64(i * hist[i])
		mB := sumB / float64(wB)
		mF := (sum - sumB) / float64(total-wB)
		v := float64(wB) * float64(total-wB) * (mB - mF) * (mB - mF)
		if v > best {
			best, thr = v, i
		}
	}
	return thr
}

// toGray returns a COMPACT grayscale copy (stride == width, zero origin).
func toGray(img image.Image) *image.Gray {
	if g, ok := img.(*image.Gray); ok && g.Stride == g.Rect.Dx() && g.Rect.Min == (image.Point{}) {
		return g
	}
	b := img.Bounds()
	out := image.NewGray(image.Rect(0, 0, b.Dx(), b.Dy()))
	for y := 0; y < b.Dy(); y++ {
		for x := 0; x < b.Dx(); x++ {
			out.Set(x, y, img.At(b.Min.X+x, b.Min.Y+y))
		}
	}
	return out
}

// cropGray returns a compact grayscale copy of rectangle r of g.
func cropGray(g *image.Gray, r image.Rectangle) *image.Gray {
	r = r.Intersect(g.Bounds())
	out := image.NewGray(image.Rect(0, 0, r.Dx(), r.Dy()))
	for y := 0; y < r.Dy(); y++ {
		for x := 0; x < r.Dx(); x++ {
			out.SetGray(x, y, g.GrayAt(r.Min.X+x, r.Min.Y+y))
		}
	}
	return out
}

// DecodeImageReader decodes all QR symbols from an encoded image stream (PNG/JPEG/TIFF).
func DecodeImageReader(r io.Reader) ([]string, error) {
	img, _, err := image.Decode(r)
	if err != nil {
		return nil, fmt.Errorf("qr: image decode: %w", err)
	}
	return DecodeImage(img)
}
