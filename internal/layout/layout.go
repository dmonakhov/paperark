// Package layout renders a shard set onto pages: a cover sheet with the restore procedure, then a
// grid of labeled QR codes interleaved round-robin across the document's Reed-Solomon groups, so
// that losing whole pages spreads evenly over every group - which makes the page-loss tolerance an
// exact, printable guarantee instead of a probability.
package layout

import (
	"fmt"
	"image"
	"image/color"
	"math"
	"strings"

	"github.com/dmonakhov/paperark/internal/doc"
	"github.com/dmonakhov/paperark/internal/pdf"
	"github.com/dmonakhov/paperark/internal/qr"
	"github.com/dmonakhov/paperark/internal/shard"
)

// RenderRasters draws the code pages as grayscale images at pxPerModule pixels per QR module, for the
// in-process self-test (decode the artifact before trusting it). It uses the same interleaved grid as
// the PDF and draws each code with its full quiet zone, white gutters between codes, no labels - the
// QR content is what the self-test verifies. Decode these with the embedded decoder and/or zbar, then
// reconstruct: a few missed codes are covered by parity, exactly as on real paper.
func RenderRasters(d *doc.Document, p Profile, pxPerModule int) ([]*image.Gray, error) {
	_, _, _, _, cols, rows, err := grid(p)
	if err != nil {
		return nil, err
	}
	perPage := cols * rows
	order := interleave(d.Shards)
	numPages := (len(d.Shards) + perPage - 1) / perPage
	q := p.QuietModules
	smod := qr.Size(p.Version) + 2*q // code box in modules incl. quiet zone
	cellPx := smod * pxPerModule
	gap := 2 * pxPerModule // white gutter so adjacent codes never touch
	step := cellPx + gap
	var pages []*image.Gray
	for page := 0; page < numPages; page++ {
		img := image.NewGray(image.Rect(0, 0, cols*step+gap, rows*step+gap))
		for i := range img.Pix {
			img.Pix[i] = 255
		}
		for slot := 0; slot < perPage; slot++ {
			n := page*perPage + slot
			if n >= len(order) {
				break
			}
			s := d.Shards[order[n]]
			line, err := s.Encode()
			if err != nil {
				return nil, err
			}
			m, err := qr.Encode(line, p.Version, p.Level)
			if err != nil {
				return nil, err
			}
			col, row := slot%cols, slot/cols
			ox := gap + col*step + q*pxPerModule
			oy := gap + row*step + q*pxPerModule
			for r := range m {
				for c := range m[r] {
					if !m[r][c] {
						continue
					}
					for dy := 0; dy < pxPerModule; dy++ {
						for dx := 0; dx < pxPerModule; dx++ {
							img.SetGray(ox+c*pxPerModule+dx, oy+r*pxPerModule+dy, color.Gray{Y: 0})
						}
					}
				}
			}
		}
		pages = append(pages, img)
	}
	return pages, nil
}

const mmToPt = 72.0 / 25.4

type Profile struct {
	Version      int     // QR symbol version
	Level        qr.EC   // QR error correction level
	ModuleMM     float64 // module size in millimeters
	QuietModules int     // quiet zone, in modules, around each symbol
	PageW, PageH float64 // points
	MarginPt     float64
	LabelPt      float64 // label font size
	Instructions string  // cover (default): print the cover sheet; none: code pages only (footer still carries recovery)
}

// Default is the v0 working profile; final values are frozen by the print-scan test rig.
func Default() Profile {
	return Profile{
		Version: 13, Level: qr.Q, ModuleMM: 0.5, QuietModules: 4,
		PageW: pdf.A4Width, PageH: pdf.A4Height, MarginPt: 36, LabelPt: 8,
		Instructions: "cover",
	}
}

// PayloadSize returns the shard payload byte budget for the profile: symbol capacity minus the
// worst-case header length, in Base32 (8 chars per 5 bytes, unpadded).
//
// It is rounded DOWN to a multiple of 5 bytes so the Base32 of every payload is a whole number of
// 8-char groups - it then needs no '=' padding (which is not in the scanner-safe QR-alphanumeric
// charset anyway) and decodes with ANY RFC 4648 tool during a manual recovery, e.g.
// `... | cut -d: -f6 | base32 -d`. Without this, GNU base32 -d rejects the unpadded tail.
func (p Profile) PayloadSize() (int, error) {
	capacity, err := qr.Capacity(p.Version, p.Level)
	if err != nil {
		return 0, err
	}
	const maxHeader = len("PA1:XXXXXXXX:G99.99:D255.255:CCCCCCCC:")
	chars := capacity - maxHeader
	if chars < 8 {
		return 0, fmt.Errorf("layout: V%d capacity %d too small", p.Version, capacity)
	}
	return (chars * 5 / 8) / 5 * 5, nil
}

// interleave orders shards round-robin across groups (g1s1 g2s1 ... g1s2 g2s2 ...), so any
// physical page holds a near-equal slice of every group. Within a single-group document the order
// is simply sequential - position is irrelevant to an any-K-of-N code.
func interleave(shards []shard.Shard) []int {
	byGroup := map[int][]int{}
	maxLen, ng := 0, 0
	for i, s := range shards {
		byGroup[s.Grp] = append(byGroup[s.Grp], i)
		if len(byGroup[s.Grp]) > maxLen {
			maxLen = len(byGroup[s.Grp])
		}
		if s.Grp > ng {
			ng = s.Grp
		}
	}
	order := make([]int, 0, len(shards))
	for i := 0; i < maxLen; i++ {
		for g := 1; g <= ng; g++ {
			if i < len(byGroup[g]) {
				order = append(order, byGroup[g][i])
			}
		}
	}
	return order
}

// PageLossTolerance returns how many WHOLE code pages can be lost with recovery still guaranteed:
// the per-page per-group shard counts are computed from the actual interleaved placement, and the
// worst pages are charged against every group's parity budget.
func PageLossTolerance(d *doc.Document, p Profile) (int, error) {
	perPage, err := PerPage(p)
	if err != nil {
		return 0, err
	}
	order := interleave(d.Shards)
	numPages := (len(order) + perPage - 1) / perPage
	ng := len(d.Groups)
	perPageGroup := make([][]int, numPages)
	for pg := range perPageGroup {
		perPageGroup[pg] = make([]int, ng+1)
	}
	for slot, idx := range order {
		perPageGroup[slot/perPage][d.Shards[idx].Grp]++
	}
	tol := numPages
	for g := 1; g <= ng; g++ {
		worst := 0
		for pg := range perPageGroup {
			if perPageGroup[pg][g] > worst {
				worst = perPageGroup[pg][g]
			}
		}
		if worst == 0 {
			continue
		}
		if t := d.Groups[g-1].M / worst; t < tol {
			tol = t
		}
	}
	return tol, nil
}

// Options carries per-document presentation extras.
type Options struct {
	DecoderSrc []byte // non-nil: append the recovery appendix (arkrec.c listing + base64 form)
	Comment    string // user note printed on the cover sheet (presentation-only, not in shards)
	Generator  string // version string of the writing tool, shown on the cover
	ArkrecSHA  string // full lowercase hex SHA-256 of arkrec.c, printed in the page footer for verification
}

func (p Profile) withCover() bool {
	return p.Instructions == "cover" || p.Instructions == ""
}

// Code-page vertical layout constants. The grid is top-anchored gridTopMargin below the page edge and
// reserves footerGap of clearance above the footer block. gridTopMargin is DELIBERATELY tighter than the
// 36pt bottom margin (the QR quiet zone borders the codes, so the codes need little extra top whitespace):
// it gives the grid back the vertical room the 4-line footer would otherwise steal, so the height-
// constrained V13 symbol keeps its VALIDATED 0.522mm module (see TestModuleSizesFrozen). Do not raise it
// without re-checking the frozen module test - shrinking the grid drops V13 below the 0.51mm scanner floor.
const (
	gridTopMargin = 24.0 // grid top inset from the page edge (tighter than the 36pt bottom margin, on purpose)
	footerGap     = 4.0  // blank between the lowest index label and the footer block
	footerLineH   = 10.0 // footer line pitch
	footerBaseDY  = 14.0 // bottom (RECOVER command) footer baseline, below the bottom margin
	footerLines   = 4    // SOURCES / META / DOC-SHA256 / RECOVER - keep in sync with footer()
)

// footerBlockTop is the y (from the page bottom) of the top edge of the footer text block.
func (p Profile) footerBlockTop() float64 {
	return p.MarginPt - footerBaseDY + float64(footerLines-1)*footerLineH + p.LabelPt
}

// Render produces the complete PDF for a document.
func Render(d *doc.Document, p Profile, o Options) ([]byte, error) {
	pd := pdf.New(p.PageW, p.PageH)
	numPages, err := codePageCount(d, p)
	if err != nil {
		return nil, err
	}
	if p.withCover() {
		cover(pd.AddPage(), d, p, o, numPages)
	}
	if err := renderCodePages(pd, d, p, "", o); err != nil {
		return nil, err
	}
	if o.DecoderSrc != nil {
		if err := renderAppendix(pd, p, o.DecoderSrc); err != nil {
			return nil, err
		}
	}
	return pd.Bytes()
}

// grid computes the code-page geometry: the cell count comes from the baseline module size, then
// modules are SCALED UP so the grid fills the whole usable page area - same number of codes,
// bigger (easier to scan) symbols, no wasted margins.
func grid(p Profile) (cellW, cellH, symPt, modPt float64, cols, rows int, err error) {
	// padH is the blank below a code's index label; kept close to padW so vertical and horizontal
	// gaps between codes look balanced (a larger padH wastes a full extra row's worth of height).
	const padW, padH = 8.0, 3.0
	smod := float64(qr.Size(p.Version) + 2*p.QuietModules)
	modPt = p.ModuleMM * mmToPt
	cellW = smod*modPt + padW
	cellH = smod*modPt + p.LabelPt + padH
	usableW := p.PageW - 2*p.MarginPt
	usableH := (p.PageH - gridTopMargin) - (p.footerBlockTop() + footerGap)
	cols = int(usableW / cellW)
	rows = int(usableH / cellH)
	if cols < 1 || rows < 1 {
		err = fmt.Errorf("layout: symbol does not fit page")
		return
	}
	mw := (usableW/float64(cols) - padW) / smod
	mh := (usableH/float64(rows) - p.LabelPt - padH) / smod
	if m := math.Min(mw, mh); m > modPt {
		modPt = m
	}
	symPt = smod * modPt
	cellW = symPt + padW
	cellH = symPt + p.LabelPt + padH
	return
}

func codePageCount(d *doc.Document, p Profile) (int, error) {
	perPage, err := PerPage(p)
	if err != nil {
		return 0, err
	}
	return (len(d.Shards) + perPage - 1) / perPage, nil
}

// PerPage returns how many QR codes fit on one code page - callers pass it as doc.Params.FillTo
// so the shard count rounds up to whole pages with extra parity instead of leaving blank slots.
func PerPage(p Profile) (int, error) {
	_, _, _, _, cols, rows, err := grid(p)
	if err != nil {
		return 0, err
	}
	return cols * rows, nil
}

// renderCodePages draws the shuffled QR grid for one document; tag prefixes the footer (used to
// mark the appendix decoder pages).
func renderCodePages(pd *pdf.Doc, d *doc.Document, p Profile, tag string, o Options) error {
	cellW, cellH, symPt, modPt, cols, rows, err := grid(p)
	if err != nil {
		return err
	}
	perPage := cols * rows
	order := interleave(d.Shards)
	numPages := (len(d.Shards) + perPage - 1) / perPage
	// Top-anchor the grid gridTopMargin below the page edge; the leftover vertical slack falls into the
	// gap above the footer (>= footerGap) rather than being split to the top - keeping the top blank tight
	// (so V13 keeps its module size) and a partial last page's empty slots at the bottom.
	regionTop := p.PageH - gridTopMargin
	xoff := (p.PageW - 2*p.MarginPt - float64(cols)*cellW) / 2

	for page := 0; page < numPages; page++ {
		pg := pd.AddPage()
		for slot := 0; slot < perPage; slot++ {
			n := page*perPage + slot
			if n >= len(order) {
				break
			}
			s := d.Shards[order[n]]
			line, err := s.Encode()
			if err != nil {
				return err
			}
			matrix, err := qr.Encode(line, p.Version, p.Level)
			if err != nil {
				return err
			}
			col, row := slot%cols, slot/cols
			x := p.MarginPt + xoff + float64(col)*cellW + float64(p.QuietModules)*modPt
			top := regionTop - float64(row)*cellH
			y := top - symPt + float64(p.QuietModules)*modPt
			pg.QR(x, y, modPt, matrix)
			label := fmt.Sprintf("%c%0*d.%d", s.Type, digits(s.Cnt), s.Idx, s.Cnt)
			if s.GrpCnt > 1 {
				label = fmt.Sprintf("G%d %s", s.Grp, label)
			}
			pg.Text(x, top-symPt-p.LabelPt, p.LabelPt, label)
		}
		footer(pg, p, d, o, tag, page, numPages)
	}
	return nil
}

// footer draws the multi-line page footer. It is the ONLY text guaranteed on every code page (even
// with --instructions none, when there is no cover), so it carries a self-contained recovery kit -
// neither the cover nor the metadata shard (the M code) is needed to use it:
//
//	SOURCES     where to obtain paperark + the verifiable SHA-256 of the printed arkrec.c decoder
//	META        DOC/LEN/GEOM/KEYFPR/container/NAME the command and verification consume
//	DOC-SHA256  the 256-bit integrity tag of the recovered file (sha256sum must match) + a lead-in to:
//	RECOVER     the exact coreutils-only command (no paperark, no compiler, no Reed-Solomon)
//
// Lines are stacked upward from the bottom margin; the RECOVER command is the bottom-most line and
// carries the right-aligned page index. Each line stays within the ~109-char monospace usable width;
// the command bakes in the 8-char DOCID and the LEN digits (at most ~98 chars even for the largest
// input). Only a multi-hundred-page backup makes the command long enough to crowd the page index, in
// which case the index rides the META line's right edge instead (META truncates NAME to make room).
func footer(pg *pdf.Page, p Profile, d *doc.Document, o Options, tag string, page, numPages int) {
	charPt := 0.6 * p.LabelPt // monospace advance width
	usableW := p.PageW - 2*p.MarginPt
	pageStr := fmt.Sprintf("page %d/%d", page+1, numPages)
	pageW := float64(len(pageStr)) * charPt

	src := "SOURCES github.com/dmonakhov/paperark"
	if len(o.ArkrecSHA) >= 12 {
		src += "  arkrec.c sha256:" + o.ArkrecSHA[:12]
	}
	src += "  mirror:__________"

	// The DOCID and LEN are baked into the command (not $DOC/$LEN), so the printed line runs as-is;
	// qrs.txt is the file of scanned code lines; the META and DOC-SHA256 lines above feed the verify.
	cmd := "$ " + bashRecoverCmd(d.DocID, d.Meta.Len)
	pageOnCmd := float64(len(cmd))*charPt+8+pageW <= usableW

	// META is aligned with SOURCES (data column at char 8). Reserve the page-index slot, and truncate
	// NAME to fit, only when the index has to ride this line.
	metaReserve := 0.0
	if !pageOnCmd {
		metaReserve = pageW + 8
	}
	meta := fmt.Sprintf("META   %sDOC=%s LEN=%d GEOM=K%d/M%d", tag, d.DocID, d.Meta.Len, d.Meta.K, d.Meta.M)
	if d.Meta.KeyFPR != "" {
		meta += " KEYFPR=" + d.Meta.KeyFPR
	}
	if d.Meta.Container != "" {
		meta += " " + d.Meta.Container
	}
	meta += " NAME="
	maxName := int((usableW - metaReserve - float64(len(meta))*charPt) / charPt)
	name := d.Meta.Name
	if maxName < 1 {
		name = ""
	} else if len(name) > maxName {
		name = name[:maxName-1] + "~"
	}
	meta += name

	sha := "DOC-SHA256 " + d.Meta.SHA256 + ", to restore without paperark:"

	// top -> bottom; the command is bottom-most. Keep the count in sync with footerLines.
	lines := []string{src, meta, sha, cmd}
	bottomY := p.MarginPt - footerBaseDY
	for i, ln := range lines {
		y := bottomY + float64(len(lines)-1-i)*footerLineH
		pg.Text(p.MarginPt, y, p.LabelPt, ln)
	}
	pageY := bottomY // on the command line by default; on META (2 lines up) for an oversized command
	if !pageOnCmd {
		pageY = bottomY + 2*footerLineH
	}
	pg.Text(p.PageW-p.MarginPt-pageW, pageY, p.LabelPt, pageStr)
}

func digits(n int) int { return len(fmt.Sprintf("%d", n)) }

// bashRecoverCmd is the coreutils-only reconstruct pipeline with the document's real DOCID and LEN
// substituted in, so the printed line is copy-paste runnable - no shell variables to fill in (matches
// qr-backup's printed recovery line). qrs.txt = the file of scanned PA1 code lines (a self-explanatory
// name: it is a text file of QR codes). File content is exactly the :D shards (metadata is the separate
// :M type), and zero-padded GRP/IDX make a plain sort put them in file order. Spaces around the pipes
// for readability. No Reed-Solomon: every :D code must be present.
func bashRecoverCmd(docID string, blobLen int) string {
	return fmt.Sprintf(`sort -u qrs.txt | grep -E "^PA1:%s:G[0-9.]+:D" | cut -d: -f6 | base32 -d | head -c %d`,
		docID, blobLen)
}

func wrap(s string, width int) []string {
	var out []string
	for len(s) > width {
		cut := width
		for cut > 0 && s[cut] != ' ' {
			cut--
		}
		if cut == 0 {
			cut = width
		}
		out = append(out, s[:cut])
		s = strings.TrimLeft(s[cut:], " ")
	}
	return append(out, s)
}

func cover(pg *pdf.Page, d *doc.Document, p Profile, o Options, numPages int) {
	loss := float64(d.M) / float64(d.K+d.M)
	y := p.PageH - p.MarginPt - 16
	put := func(size float64, s string) {
		pg.Text(p.MarginPt, y, size, s)
		y -= size * 1.35
	}
	head := func(s string) {
		y -= 4
		put(10, s)
		y -= 1
	}
	body := func(s string) { put(8, s) } // standard cover-sheet text
	pageTol, _ := PageLossTolerance(d, p)

	put(12, "PAPERARK PAPER BACKUP - COVER SHEET")
	y -= 2
	gen := strings.TrimSpace("paperark " + o.Generator)
	body(fmt.Sprintf("One file stored as QR codes. Format PA1, writer %s. This page = the recovery manual.", gen))

	head("THE DOCUMENT")
	body(fmt.Sprintf("Name:      %s   (%d bytes)", d.Meta.Name, d.Meta.Len))
	body(fmt.Sprintf("DOCID:     %s", d.DocID))
	body(fmt.Sprintf("SHA-256:   %s", d.Meta.SHA256))
	body(fmt.Sprintf("Codes:     %d data (K) + %d parity (M) = %d QR codes, %d group(s), %d pages  [GEOM=K%d/M%d]",
		d.K, d.M, d.K+d.M, len(d.Groups), numPages, d.K, d.M))
	psize, _ := p.PayloadSize()
	body(fmt.Sprintf("Symbols:   QR version %d, error correction %c, %d-byte payload per code",
		p.Version, "LMQH"[p.Level], psize))
	if d.Meta.Container == "7z-aes256" {
		body("Encrypted: standard 7z AES-256; open the recovered file with 7-Zip. Passphrase not printed.")
	}
	if d.Meta.KeyFPR != "" {
		body(fmt.Sprintf("KEYFPR:    %s  - passphrase fingerprint: load mnemonic into any signer, compare XFP.", d.Meta.KeyFPR))
	}
	if o.Comment != "" {
		first := true
		for _, l := range wrap(o.Comment, 84) {
			if first {
				body("Note:      " + l)
				first = false
			} else {
				body("           " + l)
			}
		}
	}
	pg.Line(p.MarginPt+10, y-2, p.PageW-p.MarginPt, y-2, 0.4)
	y -= 8

	head("DAMAGE TOLERANCE")
	if len(d.Groups) <= 1 {
		line := fmt.Sprintf("ANY %d of %d codes rebuild the file; up to %d (%.0f%%) codes",
			d.K, d.K+d.M, d.M, loss*100)
		if numPages > 1 && pageTol >= 1 {
			pages := "pages"
			if pageTol == 1 {
				pages = "page"
			}
			line += fmt.Sprintf(" or %d whole %s", pageTol, pages)
		}
		body(line + " may be lost.")
	} else {
		body(fmt.Sprintf("Each group rebuilds from ANY K of its N codes (~%.0f%% of every group); codes are spread over the", loss*100))
		body(fmt.Sprintf("pages so page loss hits every group evenly - you can lose ANY %d entire page(s) of the %d.", pageTol, numPages))
	}

	head("HOW TO RESTORE (no special skills needed, scan order never matters)")
	body("1. Scan or photograph every code page. Flatbed at 600 DPI is best.")
	body("2. Get the paperark program (sources below), run:  paperark restore -o FILE scans/*.png")
	body("3. Verify: `sha256sum FILE` must match the SHA-256 above (first 8 chars = the DOCID).")
	if d.Meta.Container == "7z-aes256" {
		body("4. The recovered FILE is an encrypted 7z archive: open it with 7-Zip + passphrase.")
	}

	head("IF PAPERARK IS GONE (recover with standard tools, any era)")
	body("Read every code with ANY QR reader (phone, USB scanner, zbar) into one text file, one line per code.")
	body("a) Coreutils only - the exact command is the RECOVER line in every page footer:")
	body("  " + bashRecoverCmd(d.DocID, d.Meta.Len))
	body("   qrs.txt is your file of scanned code lines (one PA1 line per code). File content is exactly the")
	body("   :D shards; the metadata is the separate :M shard, so nothing needs skipping.")
	body(fmt.Sprintf(`   Read the metadata header instead with:  grep "^PA1:%s:G.*:M" qrs.txt | cut -d: -f6 | base32 -d`, d.DocID))
	body("b) Damaged scans: build the C decoder (appendix/sources below): cc arkrec.c -o arkrec; arkrec FILE lines")
	body("c) Or re-implement from the FORMAT section below - it is the complete specification.")

	head("SOFTWARE SOURCES (paper outlives URLs - verify checksums independently)")
	body("paperark + arkrec.c:  https://github.com/dmonakhov/paperark   (decoder: ref/arkrec.c)")
	if o.ArkrecSHA != "" {
		body("arkrec.c SHA-256: " + o.ArkrecSHA)
	}
	body("Permanent mirrors (write in when registered - e.g. arweave, software heritage):")
	pg.Line(p.MarginPt+10, y-2, p.PageW-p.MarginPt, y-2, 0.4)
	y -= 8

	head("FORMAT (complete specification)")
	body("Each QR code carries one ASCII line: PA1:<DOCID>:G<GRP>.<NGRP>:<D|P|M><IDX>.<CNT>:<CRC32>:<B32-PAYLOAD>")
	body("- NGRP recovery group(s), max 255 codes each. TYPE: D data, P parity, M = group 1 data slot 1,")
	body("  the metadata block (for RS, M is an ordinary data shard). IDX.CNT count within the group")
	body("  (the labels printed under the codes show the same numbers).")
	body("- CRC32: 8 hex chars of CRC-32 over the header rebuilt through its 4th colon (GRP and IDX")
	body("  zero-padded to NGRP's and CNT's width - so a plain sort orders codes) plus the payload bytes.")
	body("- PAYLOAD: Base32 of this code's payload; all payloads have equal length.")
	body("- Per group: data codes 1..K hold plain content; parity comes from systematic Vandermonde Reed-Solomon")
	body("  over GF(256), polynomial 0x11D, generator 2 (build V[r][c]=r^c, N x K multiply by inverse of its top K x K).")
	body("  ANY K codes that pass the CRC rebuild the group; missing positions are erasures.")
	body("- Content = group 1 D shards 2..K (slot 1 is the M metadata block: NAME, LEN,")
	body("  SHA256, ...), then group 2 D shards 1..K, ...; truncate the result to LEN bytes.")
	body("Standards: QR Code ISO/IEC 18004 | Base32 RFC 4648 | CRC-32 ISO 3309 (the gzip CRC, poly 0xEDB88320) |")
	body("           Reed-Solomon GF(256) | SHA-256 FIPS 180-4 | C89 | 7z AES-256")
	body("Storage: flat, dry, dark; 2-3 copies in separate places; test-restore every few years.")
	head("NOTES:")
	for y > p.MarginPt+20 {
		pg.Line(p.MarginPt, y, p.PageW-p.MarginPt, y, 0.4)
		y -= 24
	}
}
