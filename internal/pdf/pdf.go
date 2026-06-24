// Package pdf is a minimal deterministic PDF 1.4 writer: vector content only, base-14 Helvetica
// (no font embedding), no /Info, no /ID, no timestamps. Same input -> byte-identical output for a
// given Go toolchain version (content streams are zlib-compressed at a pinned level; the golden test
// in pdf_test.go catches any flate output change across toolchains - treat that as a release gate,
// not a format break: re-pin after verifying the PDF still validates).
//
// Coordinates are PDF-native: points (1/72 inch), origin at the BOTTOM-LEFT of the page, y up.
// Layout code owns any top-down conversion.
//
// QR codes are drawn as horizontally run-merged integer rectangles inside a `cm` scale transform,
// so the content stream contains only small integers (deterministic, compact) while modules land on
// exact physical sizes.
package pdf

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"strconv"
)

const (
	// page sizes in points
	A4Width      = 595.28
	A4Height     = 841.89
	LetterWidth  = 612.0
	LetterHeight = 792.0
)

type Doc struct {
	w, h  float64
	pages []*Page
}

type Page struct {
	content bytes.Buffer
}

func New(widthPt, heightPt float64) *Doc {
	return &Doc{w: widthPt, h: heightPt}
}

func (d *Doc) AddPage() *Page {
	p := &Page{}
	d.pages = append(d.pages, p)
	return p
}

// num formats a coordinate compactly and deterministically (max 2 decimals, no trailing zeros).
func num(v float64) string {
	s := strconv.FormatFloat(v, 'f', 2, 64)
	for len(s) > 0 && s[len(s)-1] == '0' {
		s = s[:len(s)-1]
	}
	if len(s) > 0 && s[len(s)-1] == '.' {
		s = s[:len(s)-1]
	}
	return s
}

// escapeText keeps the PDF string ASCII-printable and escapes the three special characters.
func escapeText(s string) string {
	var b bytes.Buffer
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' || c == '(' || c == ')':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c >= 0x20 && c < 0x7f:
			b.WriteByte(c)
		default:
			b.WriteByte('?')
		}
	}
	return b.String()
}

// Text draws s with the baseline starting at (x, y). The document uses ONE font everywhere:
// Courier (base-14, no embedding) - monospace, so hashes/ids/format lines have uniform character
// width and no 0/O-style ambiguity, and every printed string is transcription-safe. Width math is
// trivial: a character is exactly 0.6 * sizePt wide.
func (p *Page) Text(x, y, sizePt float64, s string) {
	fmt.Fprintf(&p.content, "BT /F1 %s Tf %s %s Td (%s) Tj ET\n",
		num(sizePt), num(x), num(y), escapeText(s))
}

// Rect strokes a rectangle outline with the given line width.
func (p *Page) Rect(x, y, w, h, lineWidth float64) {
	fmt.Fprintf(&p.content, "%s w %s %s %s %s re S\n",
		num(lineWidth), num(x), num(y), num(w), num(h))
}

// Line strokes a straight line (ruled hand-writing lines on the cover sheet).
func (p *Page) Line(x1, y1, x2, y2, lineWidth float64) {
	fmt.Fprintf(&p.content, "%s w %s %s m %s %s l S\n",
		num(lineWidth), num(x1), num(y1), num(x2), num(y2))
}

// QR fills the dark modules of a QR matrix. modules[row][col], row 0 at the TOP (encoder
// convention); the symbol's bottom-left corner lands at (x, y); each module is modulePt wide.
// The caller includes any quiet zone in its placement - this draws exactly the matrix given.
func (p *Page) QR(x, y, modulePt float64, modules [][]bool) {
	n := len(modules)
	if n == 0 {
		return
	}
	fmt.Fprintf(&p.content, "q %s 0 0 %s %s %s cm 0 g\n",
		num(modulePt), num(modulePt), num(x), num(y))
	for r := 0; r < n; r++ {
		row := modules[r]
		yy := n - 1 - r // flip: row 0 on top
		for c := 0; c < len(row); {
			if !row[c] {
				c++
				continue
			}
			run := 0
			for c+run < len(row) && row[c+run] {
				run++
			}
			fmt.Fprintf(&p.content, "%d %d %d 1 re\n", c, yy, run)
			c += run
		}
	}
	p.content.WriteString("f Q\n")
}

// Bytes assembles the document. Object order is fixed: 1 Catalog, 2 Pages, 3 Font, then for each
// page its Page dict and content stream. No /Info, no /ID, nothing time- or environment-dependent.
func (d *Doc) Bytes() ([]byte, error) {
	if len(d.pages) == 0 {
		return nil, fmt.Errorf("pdf: no pages")
	}
	var out bytes.Buffer
	offsets := []int{0} // object 0 is the xref free entry
	obj := func(body string) {
		offsets = append(offsets, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", len(offsets)-1, body)
	}

	out.WriteString("%PDF-1.4\n")

	kids := ""
	for i := range d.pages {
		if i > 0 {
			kids += " "
		}
		kids += fmt.Sprintf("%d 0 R", 4+2*i)
	}
	obj("<< /Type /Catalog /Pages 2 0 R >>")
	obj(fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", kids, len(d.pages)))
	obj("<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")

	for i, p := range d.pages {
		obj(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %s %s] "+
			"/Resources << /Font << /F1 3 0 R >> >> /Contents %d 0 R >>",
			num(d.w), num(d.h), 5+2*i))

		var z bytes.Buffer
		zw, err := zlib.NewWriterLevel(&z, zlib.BestCompression) // pinned level
		if err != nil {
			return nil, err
		}
		if _, err := zw.Write(p.content.Bytes()); err != nil {
			return nil, err
		}
		if err := zw.Close(); err != nil {
			return nil, err
		}
		offsets = append(offsets, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n<< /Length %d /Filter /FlateDecode >>\nstream\n",
			len(offsets)-1, z.Len())
		out.Write(z.Bytes())
		out.WriteString("\nendstream\nendobj\n")
	}

	xref := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", len(offsets))
	for _, off := range offsets[1:] {
		fmt.Fprintf(&out, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n",
		len(offsets), xref)
	return out.Bytes(), nil
}
