package main

import (
	"fmt"
	"image"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dmonakhov/paperark/internal/qr"
)

func upscale(img *image.Gray, f int) *image.Gray {
	b := img.Bounds()
	out := image.NewGray(image.Rect(0, 0, b.Dx()*f, b.Dy()*f))
	for y := 0; y < b.Dy()*f; y++ {
		for x := 0; x < b.Dx()*f; x++ {
			out.SetGray(x, y, img.GrayAt(b.Min.X+x/f, b.Min.Y+y/f))
		}
	}
	return out
}

func otsu(img *image.Gray) *image.Gray {
	var hist [256]int
	for _, p := range img.Pix {
		hist[p]++
	}
	total := len(img.Pix)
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
		between := float64(wB) * float64(total-wB) * (mB - mF) * (mB - mF)
		if between > best {
			best, thr = between, i
		}
	}
	out := image.NewGray(img.Bounds())
	for i, p := range img.Pix {
		if int(p) > thr {
			out.Pix[i] = 255
		}
	}
	return out
}

func erode(img *image.Gray, r int) *image.Gray {
	b := img.Bounds()
	out := image.NewGray(b)
	for i := range out.Pix {
		out.Pix[i] = 255
	}
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			if img.GrayAt(x, y).Y > 127 {
				continue
			}
			keep := true
			for dy := -r; dy <= r && keep; dy++ {
				for dx := -r; dx <= r && keep; dx++ {
					if dx*dx+dy*dy <= r*r && img.GrayAt(x+dx, y+dy).Y > 127 {
						keep = false
					}
				}
			}
			if keep {
				out.SetGray(x, y, black)
			}
		}
	}
	return out
}

// TestSingleVsMultiReader: gozxing's multi-symbol finder is suspected weaker than its single-
// symbol path; crop each grid cell and decode alone.
func TestSingleVsMultiReader(t *testing.T) {
	d, _ := testDocument()
	ch := Channel{ModulePx: 5, DotGain: 1, Sigma: 0, Phase: 2}
	pages := renderPages(d, ch.ModulePx)
	hi := int(float64(ss)*ch.ModulePx + 0.5)
	cellHi := (qrSizeModules() + 2*quiet) * hi
	cell := cellHi / ss
	single, multi := 0, 0
	for _, pg := range pages {
		img := dilate(pg, ch.DotGain)
		img = downsample(img, ch.Phase)
		img = blur(img, ch.Sigma)
		if got, err := qr.DecodeImage(img); err == nil {
			multi += len(got)
		}
		b := img.Bounds()
		for cy := 0; cy+cell <= b.Dy(); cy += cell {
			for cx := 0; cx+cell <= b.Dx(); cx += cell {
				sub := img.SubImage(image.Rect(cx, cy, cx+cell+2*cell/10, cy+cell+2*cell/10)).(*image.Gray)
				if got, err := qr.DecodeImage(sub); err == nil {
					single += len(got)
				}
			}
		}
	}
	t.Logf("multi-reader: %d/17, per-cell crops: %d/17", multi, single)

	// erosion attempt against the fat-module failure
	er := 0
	for _, pg := range pages {
		img := dilate(pg, ch.DotGain)
		img = downsample(img, ch.Phase)
		img = blur(img, ch.Sigma)
		if got, err := qr.DecodeImage(erode(img, 1)); err == nil {
			er += len(got)
		}
	}
	t.Logf("erode(1) multi-reader: %d/17", er)
}

// TestDecoderComparison isolates whether worst-phase failures are a gozxing weakness or a channel
// artifact: identical degraded pages go to both the shipped decoder and zbarimg.
func TestDecoderComparison(t *testing.T) {
	if testing.Short() {
		t.Skip("debug comparison")
	}
	zbar, zbarErr := exec.LookPath("zbarimg")
	d, _ := testDocument()
	cells := []Channel{
		{ModulePx: 4, DotGain: 0, Sigma: 0, Phase: 0},
		{ModulePx: 4, DotGain: 0, Sigma: 0, Phase: 2},
		{ModulePx: 5, DotGain: 1, Sigma: 0, Phase: 2},
		{ModulePx: 5, DotGain: 1, Sigma: 0.8, Phase: 2},
		{ModulePx: 6, DotGain: 1, Sigma: 1.6, Phase: 2},
	}
	dir := t.TempDir()
	for ci, ch := range cells {
		pages := renderPages(d, ch.ModulePx)
		goz, zb := 0, 0
		up, th, both := 0, 0, 0
		for i, pg := range pages {
			img := dilate(pg, ch.DotGain)
			img = downsample(img, ch.Phase)
			img = blur(img, ch.Sigma)
			if got, err := qr.DecodeImage(img); err == nil {
				goz += len(got)
			}
			if got, err := qr.DecodeImage(upscale(img, 3)); err == nil {
				up += len(got)
			}
			if got, err := qr.DecodeImage(otsu(img)); err == nil {
				th += len(got)
			}
			if got, err := qr.DecodeImage(otsu(upscale(img, 3))); err == nil {
				both += len(got)
			}
			if zbarErr == nil {
				p := filepath.Join(dir, fmt.Sprintf("c%dp%d.png", ci, i))
				f, _ := os.Create(p)
				png.Encode(f, img)
				f.Close()
				out, _ := exec.Command(zbar, "--raw", "-q", p).Output()
				zb += len(strings.Fields(string(out)))
			}
		}
		t.Logf("px=%.1f dg=%d sigma=%.1f phase=%d: gozxing %d/%d up3x %d otsu %d up3x+otsu %d zbar %d/%d",
			ch.ModulePx, ch.DotGain, ch.Sigma, ch.Phase, goz, len(d.Shards), up, th, both, zb, len(d.Shards))
	}
}

func qrSizeModules() int { return qr.Size(qrVersion) }
