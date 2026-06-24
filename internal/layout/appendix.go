package layout

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"hash/crc32"
	"strings"

	"github.com/dmonakhov/paperark/internal/pdf"
)

// Listing typography. Appendix A (the decoder source) is set TWO columns of arkrec.c, which is reflowed
// to <= 76 columns, so a row is num(3)+line(76)+check(4)+spaces = 85 chars. The appendix pages use a
// tighter margin than the rest of the document (appMarginPt vs the 36pt page margin) so the two columns
// can be set as large as possible while still fitting in 2 pages: 85*2 chars * 0.6 * 5.25pt + gutter
// fits the wider text area. (6pt is impossible: 85*2*0.6*6 = 612pt > the 595pt page even at zero margin
// - that would need arkrec.c at <= 62 cols.) The tiny two-column rows leave no room for a wider check,
// so Appendix A keeps the low-16-bit (4-hex) check; Appendix B (gzip+base64) auto-sizes its one column
// and carries the FULL 8-hex CRC-32.
const (
	listFontPt  = 5.25   // Appendix A font (two-column); the max that fits 2 pages at appMarginPt margins
	listColW    = 76     // content chars per Appendix A column (arkrec.c is kept within this)
	listGutter  = 14.0   // blank between the two columns
	appMarginPt = 18.0   // appendix page margin (tighter than the 36pt document margin, to grow the font)
	pageHdrGap  = 16.0   // gap below the "APPENDIX: ... sheet n/m" page header (was 20)
	titleGap    = 12.0   // gap below a section title, before its intro
	tabSpaces   = "    " // tabs render as 4 spaces (kept consistent with lineCheck)
)

// normalize renders a source line the way the listing prints it: tabs expanded to spaces (the PDF
// font has no tab glyph) and trailing whitespace removed. lineCheck and the printed text use this same
// form, so the per-line check always matches exactly what the reader sees and retypes.
func normalize(line string) string {
	return strings.TrimRight(strings.ReplaceAll(line, "\t", tabSpaces), " ")
}

// lineCheck is the per-line transcription check printed at the right of each row: CRC-32 (IEEE - the
// same function as the shard CRC) of the normalized line text, formatted to hexW hex digits. Appendix A
// uses 4 (low 16 bits - all its tiny two-column rows have room for); Appendix B uses the full 8. Each
// section's intro states its rule so a future reader can verify retyped lines one by one.
func lineCheck(line string, hexW int) string {
	c := crc32.ChecksumIEEE([]byte(normalize(line)))
	if hexW <= 4 {
		return fmt.Sprintf("%04X", c&0xFFFF)
	}
	return fmt.Sprintf("%08X", c)
}

// gzipDeterministic compresses with no timestamp/name so archive output stays byte-reproducible.
func gzipDeterministic(src []byte) ([]byte, error) {
	var b bytes.Buffer
	zw, err := gzip.NewWriterLevel(&b, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write(src); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

type section struct {
	title string
	intro []string // unnumbered explanation lines
	lines []string // numbered, check-suffixed content lines
	font  float64  // content font; lead = font * 1.2
	width int      // content column width for the %-*s line format
	cols  int      // 1 = single column, 2 = two columns side by side
	sep   string   // spaces between the content column and the per-line check
	csum  int      // per-line check width in hex digits (4 = low 16 bits, 8 = full CRC-32)
}

// appendixSections builds the two appendix sections. A (the decoder source) is two columns at 5pt for
// its <=76-char lines; B (gzip+base64 of the same file) is one column sized by sizeB64Section to the
// LARGEST font whose re-wrapped lines still fit a single page.
func appendixSections(src []byte, p Profile) ([]section, error) {
	srcLines := strings.Split(strings.TrimRight(string(src), "\n"), "\n")
	a := section{
		title: "APPENDIX A: arkrec.c - the reference decoder, as source text",
		intro: []string{
			"Retype (or OCR) the lines into arkrec.c (build:  cc arkrec.c -o arkrec).  Two columns: read the LEFT down, then the RIGHT, then the next sheet.",
			"The trailing 4 hex digits on each line are a check: low 16 bits of CRC-32 of the line text (trailing spaces stripped).  Verify each line as you go.",
		},
		lines: srcLines,
		font:  listFontPt,
		width: listColW,
		cols:  2,
		sep:   " ",
		csum:  4,
	}

	gz, err := gzipDeterministic(src)
	if err != nil {
		return nil, err
	}
	b64 := base64.StdEncoding.EncodeToString(gz)
	font, width := sizeB64Section(len(b64), p)
	var b64lines []string
	for off := 0; off < len(b64); off += width {
		end := off + width
		if end > len(b64) {
			end = len(b64)
		}
		b64lines = append(b64lines, b64[off:end])
	}
	b := section{
		title: "APPENDIX B: the same arkrec.c, gzipped and base64-encoded (compact alternative)",
		intro: []string{
			fmt.Sprintf("Join the %d lines below in order (strip line numbers and checks), then run:", len(b64lines)),
			"    base64 -d < joined.txt | gunzip > arkrec.c   &&   cc arkrec.c -o arkrec",
			"The trailing 8 hex digits on each line are a check: CRC-32 of the line text (trailing spaces stripped).",
			"Either appendix alone rebuilds the decoder.",
		},
		lines: b64lines,
		font:  font,
		width: width,
		cols:  1,
		sep:   "    ",
		csum:  8,
	}
	return []section{a, b}, nil
}

// sizeB64Section picks the largest font (10..6pt) whose wrapped base64 lines fit a single page;
// the line format costs 16 chars beyond the content column (3-digit number, space, the 4-space
// separator, the 8-hex check), and a Courier char is exactly 0.6*font wide.
func sizeB64Section(b64Len int, p Profile) (font float64, width int) {
	usableW := p.PageW - 2*appMarginPt
	usableH := p.PageH - 2*appMarginPt - 34 // page header + title row
	for f := 10.0; f > 6.0; f -= 0.5 {
		w := int(usableW/(0.6*f)) - 16
		rows := (b64Len+w-1)/w + 4 // intro + blank
		if float64(rows)*f*1.2 <= usableH {
			return f, w
		}
	}
	return 6.0, int(usableW/(0.6*6.0)) - 16
}

// fmtRow formats one numbered content line: number, content column, separator, per-line check.
func fmtRow(n, width int, line, sep string, hexW int) string {
	return fmt.Sprintf("%3d %-*s%s%s", n, width, normalize(line), sep, lineCheck(line, hexW))
}

// sheet is one rendered appendix page: a generic page header plus, on a section's first sheet, its
// title and intro, then body rows laid out in 1 or 2 columns (column-major within the sheet).
type sheet struct {
	title   string // section title; empty except on a section's first sheet
	intro   []string
	font    float64
	cols    int
	width   int      // content column width (chars); the full row adds number, separator and check
	body    []string // formatted rows; for cols==2, filled left column first then right
	colRows int      // rows per column on this sheet
}

// renderAppendix paginates each section into sheets (so the "sheet n/m" total is known), then renders.
func renderAppendix(pd *pdf.Doc, p Profile, src []byte) error {
	sections, err := appendixSections(src, p)
	if err != nil {
		return err
	}
	var sheets []sheet
	for _, sec := range sections {
		var body []string
		for i, l := range sec.lines {
			body = append(body, fmtRow(i+1, sec.width, l, sec.sep, sec.csum))
		}
		lead := sec.font * 1.2
		first := true
		for first || len(body) > 0 {
			sh := sheet{font: sec.font, cols: sec.cols, width: sec.width}
			// bodyTop must match the render below exactly, so pagination and drawing agree.
			bodyTop := p.PageH - appMarginPt - pageHdrGap
			if first {
				sh.title = sec.title
				sh.intro = sec.intro
				bodyTop -= titleGap + float64(len(sec.intro)+1)*lead // title + intro + blank
				first = false
			}
			rowsPerCol := int((bodyTop - appMarginPt) / lead)
			if rowsPerCol < 1 {
				rowsPerCol = 1
			}
			sh.colRows = rowsPerCol
			// Fill each sheet completely (columns top-to-bottom, left then right). A block may run
			// across a column or page break, but the line numbers and per-line checks keep retyping
			// unambiguous - and snapping breaks to blank lines wasted up to a whole extra sheet.
			take := rowsPerCol * sec.cols
			if take > len(body) {
				take = len(body)
			}
			sh.body = body[:take]
			body = body[take:]
			sheets = append(sheets, sh)
			if len(body) == 0 {
				break
			}
		}
	}

	for n, sh := range sheets {
		pg := pd.AddPage()
		y := p.PageH - appMarginPt
		pg.Text(appMarginPt, y, 9, fmt.Sprintf("APPENDIX: arkrec.c recovery - sheet %d/%d", n+1, len(sheets)))
		y -= pageHdrGap
		if sh.title != "" {
			pg.Text(appMarginPt, y, 9, sh.title)
			y -= titleGap
			for _, in := range sh.intro {
				pg.Text(appMarginPt, y, sh.font, in)
				y -= sh.font * 1.2
			}
			y -= sh.font * 1.2 // blank line under the intro
		}
		lead := sh.font * 1.2
		if sh.cols <= 1 {
			for _, r := range sh.body {
				pg.Text(appMarginPt, y, sh.font, r)
				y -= lead
			}
			continue
		}
		// Center the two-column block in the text area; listGutter separates the columns.
		// two-column is Appendix A only: row = num(3) + space(1) + content + sep(1) + check(4) = width+9
		colW := float64(sh.width+9) * 0.6 * sh.font
		leftX := appMarginPt + (p.PageW-2*appMarginPt-(2*colW+listGutter))/2
		for i, r := range sh.body {
			col := i / sh.colRows
			row := i % sh.colRows
			pg.Text(leftX+float64(col)*(colW+listGutter), y-float64(row)*lead, sh.font, r)
		}
	}
	return nil
}
