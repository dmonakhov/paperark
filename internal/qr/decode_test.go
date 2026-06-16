package qr

import (
	"image"
	"image/color"
	"sort"
	"testing"
)

// drawSymbol paints a module matrix into img at (x0, y0), scale px per module.
func drawSymbol(img *image.Gray, matrix [][]bool, x0, y0, scale int) {
	for r, row := range matrix {
		for c, dark := range row {
			if !dark {
				continue
			}
			for dy := 0; dy < scale; dy++ {
				for dx := 0; dx < scale; dx++ {
					img.SetGray(x0+c*scale+dx, y0+r*scale+dy, color.Gray{0})
				}
			}
		}
	}
}

func TestDecodeImageRoundTrip(t *testing.T) {
	lineA := "PA1:298D37CB:G1.1:D001.002:00000000:" + alnumLine(150)
	lineB := "PA1:298D37CB:G1.1:D002.002:00000000:" + alnumLine(140)
	const scale, quiet = 6, 4
	mA, err := Encode(lineA, 13, Q)
	if err != nil {
		t.Fatal(err)
	}
	mB, err := Encode(lineB, 13, Q)
	if err != nil {
		t.Fatal(err)
	}
	side := len(mA)*scale + 2*quiet*scale
	img := image.NewGray(image.Rect(0, 0, 2*side+40, side))
	for i := range img.Pix {
		img.Pix[i] = 255
	}
	drawSymbol(img, mA, quiet*scale, quiet*scale, scale)
	drawSymbol(img, mB, side+40+quiet*scale, quiet*scale, scale)

	got, err := DecodeImage(img)
	if err != nil {
		t.Fatalf("DecodeImage: %v", err)
	}
	sort.Strings(got)
	want := []string{lineA, lineB}
	sort.Strings(want)
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("decoded %d symbols: %q", len(got), got)
	}
}

func TestDecodeEmptyImage(t *testing.T) {
	img := image.NewGray(image.Rect(0, 0, 200, 200))
	for i := range img.Pix {
		img.Pix[i] = 255
	}
	got, err := DecodeImage(img)
	if err != nil || len(got) != 0 {
		t.Fatalf("blank page: got %q err %v", got, err)
	}
}
