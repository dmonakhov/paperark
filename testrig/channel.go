// Package main (testrig) is the print-scan robustness rig: it pushes rendered code pages through
// a parameterized degradation channel (print dot gain, scanner MTF blur, subpixel phase, skew,
// noise, JPEG recompression, physical occlusion) and measures per-symbol decode rate and
// document-level restore success. Pure Go: runs anywhere CI runs, no Python or external tools.
//
// The channel models a benign flatbed pipeline (the design target), not phone-camera capture:
// module size at capture and scanner MTF blur dominate decode rate, so those form the core
// factorial; skew/noise/JPEG are one-at-a-time perturbations around the operating point.
package main

import (
	"bytes"
	"image"
	"image/color"
	"image/jpeg"
	"math"
	"math/rand"
)

const ss = 4 // supersampling factor: pages render at ss*modulePx, channel downsamples to modulePx

var (
	black = color.Gray{Y: 0}
	white = color.Gray{Y: 255}
)

// dilate grows dark regions by radius r pixels (print dot gain: toner spread at the hi-res
// stage; r=1 at ss=4 is a quarter-module of gain).
func dilate(img *image.Gray, r int) *image.Gray {
	if r <= 0 {
		return img
	}
	b := img.Bounds()
	out := image.NewGray(b)
	copy(out.Pix, img.Pix)
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			if img.GrayAt(x, y).Y > 127 {
				continue
			}
			for dy := -r; dy <= r; dy++ {
				for dx := -r; dx <= r; dx++ {
					if dx*dx+dy*dy <= r*r {
						out.SetGray(x+dx, y+dy, black)
					}
				}
			}
		}
	}
	return out
}

// downsample box-filters the supersampled page down by ss with a phase offset of 0..ss-1 hi-res
// pixels (subpixel sampling alignment - a known sharp factor near the resolution limit).
func downsample(img *image.Gray, phase int) *image.Gray {
	b := img.Bounds()
	w, h := (b.Dx()-phase)/ss, (b.Dy()-phase)/ss
	out := image.NewGray(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			sum := 0
			for dy := 0; dy < ss; dy++ {
				for dx := 0; dx < ss; dx++ {
					sum += int(img.GrayAt(b.Min.X+phase+x*ss+dx, b.Min.Y+phase+y*ss+dy).Y)
				}
			}
			out.SetGray(x, y, color.Gray{Y: uint8(sum / (ss * ss))})
		}
	}
	return out
}

// blur applies a separable Gaussian with the given sigma (in final-resolution pixels) -
// the scanner MTF model.
func blur(img *image.Gray, sigma float64) *image.Gray {
	if sigma <= 0 {
		return img
	}
	radius := int(3*sigma + 0.5)
	kernel := make([]float64, 2*radius+1)
	sum := 0.0
	for i := range kernel {
		d := float64(i - radius)
		kernel[i] = math.Exp(-d * d / (2 * sigma * sigma))
		sum += kernel[i]
	}
	for i := range kernel {
		kernel[i] /= sum
	}
	b := img.Bounds()
	tmp := image.NewGray(b)
	out := image.NewGray(b)
	clamp := func(v, lo, hi int) int {
		if v < lo {
			return lo
		}
		if v > hi {
			return hi
		}
		return v
	}
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			acc := 0.0
			for i, k := range kernel {
				sx := clamp(x+i-radius, b.Min.X, b.Max.X-1)
				acc += k * float64(img.GrayAt(sx, y).Y)
			}
			tmp.SetGray(x, y, color.Gray{Y: uint8(acc + 0.5)})
		}
	}
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			acc := 0.0
			for i, k := range kernel {
				sy := clamp(y+i-radius, b.Min.Y, b.Max.Y-1)
				acc += k * float64(tmp.GrayAt(x, sy).Y)
			}
			out.SetGray(x, y, color.Gray{Y: uint8(acc + 0.5)})
		}
	}
	return out
}

// rotate applies a small skew of deg degrees around the image center (flatbed misalignment),
// bilinear sampling, white background.
func rotate(img *image.Gray, deg float64) *image.Gray {
	if deg == 0 {
		return img
	}
	b := img.Bounds()
	out := image.NewGray(b)
	sin, cos := math.Sincos(deg * math.Pi / 180)
	cx, cy := float64(b.Dx())/2, float64(b.Dy())/2
	for y := 0; y < b.Dy(); y++ {
		for x := 0; x < b.Dx(); x++ {
			// inverse map
			xf, yf := float64(x)-cx, float64(y)-cy
			sxf, syf := xf*cos+yf*sin+cx, -xf*sin+yf*cos+cy
			x0, y0 := int(math.Floor(sxf)), int(math.Floor(syf))
			if x0 < 0 || y0 < 0 || x0+1 >= b.Dx() || y0+1 >= b.Dy() {
				out.SetGray(x, y, white)
				continue
			}
			fx, fy := sxf-float64(x0), syf-float64(y0)
			v := (1-fx)*(1-fy)*float64(img.GrayAt(x0, y0).Y) +
				fx*(1-fy)*float64(img.GrayAt(x0+1, y0).Y) +
				(1-fx)*fy*float64(img.GrayAt(x0, y0+1).Y) +
				fx*fy*float64(img.GrayAt(x0+1, y0+1).Y)
			out.SetGray(x, y, color.Gray{Y: uint8(v + 0.5)})
		}
	}
	return out
}

// noise adds Gaussian sensor noise with the given stddev (gray levels), deterministic per seed.
func noise(img *image.Gray, stddev float64, seed int64) *image.Gray {
	if stddev <= 0 {
		return img
	}
	r := rand.New(rand.NewSource(seed))
	b := img.Bounds()
	out := image.NewGray(b)
	for i, p := range img.Pix {
		v := float64(p) + r.NormFloat64()*stddev
		if v < 0 {
			v = 0
		}
		if v > 255 {
			v = 255
		}
		out.Pix[i] = uint8(v)
	}
	_ = b
	return out
}

// jpegCycle recompresses at the given quality (people save scans lossy).
func jpegCycle(img *image.Gray, quality int) *image.Gray {
	if quality <= 0 {
		return img
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: quality}); err != nil {
		return img
	}
	dec, err := jpeg.Decode(&buf)
	if err != nil {
		return img
	}
	b := dec.Bounds()
	out := image.NewGray(b)
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			out.Set(x, y, dec.At(x, y))
		}
	}
	return out
}

// occlude paints n opaque blobs of the given radius (coffee, tape, tears) - deterministic per
// seed. This is what the cross-shard erasure budget exists for.
func occlude(img *image.Gray, n, radius int, seed int64) *image.Gray {
	if n <= 0 {
		return img
	}
	r := rand.New(rand.NewSource(seed))
	b := img.Bounds()
	out := image.NewGray(b)
	copy(out.Pix, img.Pix)
	for i := 0; i < n; i++ {
		cx := b.Min.X + r.Intn(b.Dx())
		cy := b.Min.Y + r.Intn(b.Dy())
		for dy := -radius; dy <= radius; dy++ {
			for dx := -radius; dx <= radius; dx++ {
				if dx*dx+dy*dy <= radius*radius {
					out.SetGray(cx+dx, cy+dy, black)
				}
			}
		}
	}
	return out
}
