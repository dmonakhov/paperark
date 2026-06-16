package main

import (
	"fmt"
	"image"
	"image/png"
	"math/rand"
	"os"
	"os/exec"
	"strings"

	"github.com/dmonakhov/paperark/internal/doc"
	"github.com/dmonakhov/paperark/internal/qr"
	"github.com/dmonakhov/paperark/internal/shard"
)

const (
	qrLevel = qr.Q
	quiet   = 4 // quiet-zone modules
	perRow  = 3
)

// qrVersion is the symbol version under test (the rig's version axis); set by -qr-version.
var qrVersion = 13

// Channel is one degradation parameter set.
type Channel struct {
	ModulePx float64 // module size at capture, in scanner pixels (THE dominant factor)
	DotGain  int     // hi-res dilation radius (1 = 1/4 module at ss=4)
	Sigma    float64 // Gaussian MTF blur at capture resolution
	Phase    int     // subpixel offset 0..ss-1
	SkewDeg  float64
	Noise    float64 // gray-level stddev
	JPEGQ    int     // 0 = lossless
	Occlude  int     // number of damage blobs (radius = 2 symbols' worth)
}

// Result of pushing one document through the channel.
type Result struct {
	Symbols     int
	Decoded     int // shipped decoder (gozxing + cascade)
	ZbarDecoded int // independent reference; -1 when zbarimg is unavailable
	Restored    bool
}

// testDocument builds a deterministic 2000-byte document; the payload size follows the version
// under test exactly as the layout package computes it (header 38 chars, Base32).
func testDocument() (*doc.Document, []byte) {
	capacity, err := qr.Capacity(qrVersion, qrLevel)
	if err != nil {
		panic(err)
	}
	psize := (capacity - 38) * 5 / 8
	r := rand.New(rand.NewSource(7))
	blob := make([]byte, 2000)
	r.Read(blob)
	d, err := doc.Build(blob, doc.Params{Name: "rig.bin", PayloadSize: psize, LossFrac: 0.34})
	if err != nil {
		panic(err)
	}
	return d, blob
}

// renderPages draws the shard QR codes onto supersampled grayscale pages (ss * modulePx per
// module), perRow symbols per row, 2 rows per page.
func renderPages(d *doc.Document, modulePx float64) []*image.Gray {
	hi := int(float64(ss)*modulePx + 0.5)
	symMod := qr.Size(qrVersion) + 2*quiet
	cell := symMod * hi
	perPage := perRow * 2

	var pages []*image.Gray
	for start := 0; start < len(d.Shards); start += perPage {
		n := len(d.Shards) - start
		if n > perPage {
			n = perPage
		}
		rows := (n + perRow - 1) / perRow
		img := image.NewGray(image.Rect(0, 0, perRow*cell+2*hi, rows*cell+2*hi))
		for i := range img.Pix {
			img.Pix[i] = 255
		}
		for i := 0; i < n; i++ {
			s := d.Shards[start+i]
			line, err := s.Encode()
			if err != nil {
				panic(err)
			}
			m, err := qr.Encode(line, qrVersion, qrLevel)
			if err != nil {
				panic(err)
			}
			x0 := hi + (i%perRow)*cell + quiet*hi
			y0 := hi + (i/perRow)*cell + quiet*hi
			for r, row := range m {
				for c, dark := range row {
					if !dark {
						continue
					}
					for dy := 0; dy < hi; dy++ {
						for dx := 0; dx < hi; dx++ {
							img.SetGray(x0+c*hi+dx, y0+r*hi+dy, black)
						}
					}
				}
			}
		}
		pages = append(pages, img)
	}
	return pages
}

// Run pushes the document through the channel and decodes with the SHIPPED reader (gozxing +
// preprocessing cascade) and, when available, zbarimg as the independent reference - the format's
// margin is the reference number; the binary's margin is the shipped number.
func Run(d *doc.Document, blob []byte, ch Channel) Result {
	pages := renderPages(d, ch.ModulePx)
	var lines strings.Builder
	res := Result{Symbols: len(d.Shards), ZbarDecoded: -1}
	zbar, zbarErr := exec.LookPath("zbarimg")
	if zbarErr == nil {
		res.ZbarDecoded = 0
	}
	for i, pg := range pages {
		img := dilate(pg, ch.DotGain)
		img = downsample(img, ch.Phase)
		img = blur(img, ch.Sigma)
		img = rotate(img, ch.SkewDeg)
		img = noise(img, ch.Noise, int64(1000+i))
		img = jpegCycle(img, ch.JPEGQ)
		if ch.Occlude > 0 && i == 0 {
			// physical damage is localized: blobs hit one page, each about one symbol wide -
			// surviving it is the cross-shard parity budget's job
			radius := int(ch.ModulePx * float64(qr.Size(qrVersion)) / 2)
			img = occlude(img, ch.Occlude, radius, int64(2000+i))
		}
		if got, err := qr.DecodeImage(img); err == nil {
			for _, l := range got {
				lines.WriteString(l + "\n")
				res.Decoded++
			}
		}
		if zbarErr == nil {
			res.ZbarDecoded += zbarCount(zbar, img)
		}
	}
	shards, _ := doc.ParseLines(strings.NewReader(lines.String()))
	if got, _, err := doc.Assemble(shards); err == nil && shard.DocID(got) == d.DocID {
		res.Restored = true
	}
	return res
}

func zbarCount(zbar string, img *image.Gray) int {
	f, err := os.CreateTemp("", "rig*.png")
	if err != nil {
		return 0
	}
	defer os.Remove(f.Name())
	png.Encode(f, img)
	f.Close()
	out, _ := exec.Command(zbar, "--raw", "-q", f.Name()).Output()
	n := 0
	for _, l := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(l) != "" {
			n++
		}
	}
	return n
}

func cellLabel(ch Channel) string {
	return fmt.Sprintf("px=%.1f dg=%d sigma=%.1f", ch.ModulePx, ch.DotGain, ch.Sigma)
}
