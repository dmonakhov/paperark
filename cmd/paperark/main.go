// paperark - paper backup with a hard K-of-N recovery guarantee.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"flag"
	"fmt"
	"image"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/term"

	paperark "github.com/dmonakhov/paperark"
	"github.com/dmonakhov/paperark/internal/bip39"
	"github.com/dmonakhov/paperark/internal/doc"
	"github.com/dmonakhov/paperark/internal/layout"
	"github.com/dmonakhov/paperark/internal/qr"
	"github.com/dmonakhov/paperark/internal/sevenz"
	"github.com/dmonakhov/paperark/internal/shard"
	"github.com/dmonakhov/paperark/internal/xfp"
)

const version = "0.0.1-dev"

const usage = `paperark %s - back up data to paper as QR codes

usage: paperark <command> [args]

commands:
  encode    [-o out.pdf] [--loss 0.34] [--name N] [--comment TEXT] [--archive]
            [--encrypt | --passgen] [--add-fpr] [--validate-bip39=false] <file>
            file -> printable PDF.
            --encrypt   wrap in a standard 7z AES-256 container; the passphrase is
                        prompted (no echo) and must be a valid BIP-39 mnemonic unless
                        --validate-bip39=false. Any stock 7-Zip can decrypt the result.
            --passgen   like age -p: generate a fresh 12-word BIP-39 passphrase
                        automatically, print it once with its KEYFPR, and encrypt with
                        it (implies --encrypt; write the words down immediately).
            --passphrase-file F
                        read the passphrase from file F instead of prompting (implies
                        --encrypt; for scripting). Only the trailing newline is stripped.
            --add-fpr   print the passphrase KEYFPR on the cover sheet and store it in
                        the metadata shard (verify possession on any hardware signer).
            --comment   free-text note printed on the cover sheet.
            --archive   append the recovery appendix (arkrec.c as checksummed source
                        text and as a gzip+base64 block).
            --qr-version N
                        QR symbol version 10..16 (default 13). 13/14/15 share the same
                        page grid: 15 packs ~24%% more data per page at a ~9%% smaller
                        module - prefer it with 600 DPI scans; 13 keeps the widest
                        scan margins. Restore reads any version automatically.
            --instructions cover|none
                        cover (default) prints the full cover sheet incl. the archivist
                        standards list; none omits it. Either way every code page carries
                        the self-contained recovery footer (sources, the coreutils restore
                        command, the blob SHA-256, and the DOC/LEN/GEOM/KEYFPR metadata).
            After writing, paperark SELF-TESTS by default: it re-renders the codes and
            decodes them (embedded decoder, and zbar if installed), requiring the file to
            reconstruct AND at least 95%% of the codes to decode - a hard gate (mere
            reconstruction is not enough; parity must stay nearly intact for real loss). If
            mutool/pdftoppm is installed it ALSO verifies the ACTUAL written PDF, and with a
            C compiler the printed arkrec.c reference decoder too. --no-self-test skips it.
  restore   -o FILE [--interactive | --lines L] [--decrypt | --passphrase-file F]
            [--decoder-cmd CMD] [scan.png ...]
            scans -> FILE. Image args (PNG/JPEG/TIFF) decode with the built-in QR reader;
            if that decode is incomplete and zbarimg is installed it is used AUTOMATICALLY
            as a fallback (built-in needs ~300 DPI; zbar reads lower-DPI scans).
            --lines L   add pre-scanned text lines (USB scanner / any QR app), one code per
                        row; may be mixed with image args.
            --interactive
                        read codes live from stdin (a USB HID scanner types one line per
                        QR), print a running per-group tally, and stop by itself the instant
                        enough codes are in to reconstruct (Ctrl-D finishes early).
            --decoder-cmd CMD
                        force an external decoder instead of the built-in (CMD gets the
                        image path appended; one line per code on stdout, e.g.
                        'zbarimg --raw -q').
            --decrypt   decrypt a 7z-contained document in one step (passphrase prompted;
                        plain ` + "`7z x`" + ` works too).
            --passphrase-file F
                        read the decryption passphrase from F instead of prompting (implies
                        --decrypt; for scripting). Only the trailing newline is stripped.
  passgen   [--words 12]
            generate a checksum-valid BIP-39 mnemonic and print it once with its
            KEYFPR (BIP-32 master fingerprint - the value any hardware signer shows).
  passcheck verify a mnemonic (read without echo): word membership, BIP-39 checksum,
            and its KEYFPR - compare against the cover sheet or your signer.
  version   print version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, usage, version)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "version":
		fmt.Println("paperark", version)
	case "encode":
		err = cmdEncode(os.Args[2:])
	case "restore":
		err = cmdRestore(os.Args[2:])
	case "passgen":
		err = cmdPassgen(os.Args[2:])
	case "passcheck":
		err = cmdPasscheck(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "paperark: unknown command %q\n", os.Args[1])
		fmt.Fprintf(os.Stderr, usage, version)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "paperark %s: %v\n", os.Args[1], err)
		os.Exit(1)
	}
}

var stdin = bufio.NewReader(os.Stdin)

// readPass reads a passphrase without echo on a real terminal; piped stdin (scripts, tests) falls
// back to a plain line read, where echo is the pipe's problem, not ours.
func readPass(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	if term.IsTerminal(int(os.Stdin.Fd())) {
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", fmt.Errorf("reading passphrase: %w", err)
		}
		return string(b), nil
	}
	line, err := stdin.ReadString('\n')
	if err != nil {
		return "", fmt.Errorf("reading passphrase: %w", err)
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// readPassFile reads a passphrase from a file (for scripting), stripping only the trailing line
// terminator - exactly like the piped readPass path, so no extra normalization creeps in: the bytes
// fed to the KDF and fingerprint are the file's content minus its final newline. Any embedded newline
// or non-ASCII then trips bip39.Validate / the 7z ASCII guard, so a malformed file fails loudly.
func readPassFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("reading passphrase file: %w", err)
	}
	return strings.TrimRight(string(data), "\r\n"), nil
}

func cmdPassgen(args []string) error {
	fs := flag.NewFlagSet("passgen", flag.ExitOnError)
	numWords := fs.Int("words", 12, "mnemonic length (12/15/18/21/24)")
	fs.Parse(args)
	m, err := bip39.Generate(*numWords)
	if err != nil {
		return err
	}
	fpr, err := xfp.FromMnemonic(m)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "%d-word BIP-39 mnemonic (%d bits) - shown once, never stored:\n\n", *numWords, *numWords*32/3)
	fmt.Println(m)
	fmt.Println("KEYFPR:", fpr)
	fmt.Fprintf(os.Stderr, "\nwrite both down now; verify your copy later with: paperark passcheck\n")
	return nil
}

func cmdPasscheck(args []string) error {
	flag.NewFlagSet("passcheck", flag.ExitOnError).Parse(args)
	m, err := readPass("Mnemonic (input hidden on terminals): ")
	if err != nil {
		return err
	}
	n, err := bip39.Validate(m)
	if err != nil {
		return err
	}
	fpr, err := xfp.FromMnemonic(m)
	if err != nil {
		return err
	}
	fmt.Printf("OK: valid %d-word BIP-39 mnemonic (checksum verified)\n", n)
	fmt.Printf("KEYFPR: %s  (must match the cover sheet / your signer's displayed XFP)\n", fpr)
	return nil
}

func cmdEncode(args []string) error {
	fs := flag.NewFlagSet("encode", flag.ExitOnError)
	out := fs.String("o", "", "output PDF path (default <file>.paperark.pdf)")
	loss := fs.Float64("loss", 0.34, "survivable fraction of lost QR codes [0, 0.5]")
	name := fs.String("name", "", "document name on the cover sheet (default basename)")
	encrypt := fs.Bool("encrypt", false, "wrap in a 7z AES-256 container (passphrase prompted)")
	passgen := fs.Bool("passgen", false, "auto-generate a 12-word BIP-39 passphrase and encrypt with it")
	passFile := fs.String("passphrase-file", "", "read the encryption passphrase from this file (implies --encrypt; for scripting)")
	addFPR := fs.Bool("add-fpr", false, "print the passphrase KEYFPR on the cover sheet and metadata")
	validate := fs.Bool("validate-bip39", true, "require the passphrase to be a valid BIP-39 mnemonic")
	comment := fs.String("comment", "", "free-text note printed on the cover sheet")
	archive := fs.Bool("archive", false, "append the recovery appendix (arkrec.c listing + base64)")
	instructions := fs.String("instructions", "cover", "cover sheet: cover (print it) or none (omit; footer still carries recovery)")
	qrVersion := fs.Int("qr-version", 13, "QR symbol version 10..16 (15 = ~24% denser pages, slimmer scan margins)")
	noSelfTest := fs.Bool("no-self-test", false, "skip the post-encode self-test (decode the artifact and verify it reconstructs)")
	fs.Parse(args)
	if *qrVersion < 10 || *qrVersion > 16 {
		return fmt.Errorf("--qr-version must be 10..16 (got %d)", *qrVersion)
	}
	switch *instructions {
	case "cover", "none":
	default:
		return fmt.Errorf("--instructions must be cover or none (got %q)", *instructions)
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("want exactly one input file")
	}
	in := fs.Arg(0)
	blob, err := os.ReadFile(in)
	if err != nil {
		return err
	}
	if *name == "" {
		*name = filepath.Base(in)
	}
	if *out == "" {
		*out = in + ".paperark.pdf"
	}

	if *passgen || *passFile != "" {
		*encrypt = true
	}
	if *passgen && *passFile != "" {
		return fmt.Errorf("use --passgen OR --passphrase-file, not both")
	}
	container, keyFPR := "", ""
	if *encrypt {
		var pass string
		if *passgen {
			var err error
			pass, err = bip39.Generate(12)
			if err != nil {
				return err
			}
			fpr, err := xfp.FromMnemonic(pass)
			if err != nil {
				return err
			}
			fmt.Fprintf(os.Stderr, "generated 12-word passphrase (shown ONCE, never stored) - write it down NOW:\n\n")
			fmt.Fprintf(os.Stderr, "    %s\n    KEYFPR: %s\n\n", pass, fpr)
			if *addFPR {
				keyFPR = fpr
			}
		} else {
			var err error
			if *passFile != "" {
				pass, err = readPassFile(*passFile)
				if err != nil {
					return err
				}
			} else {
				pass, err = readPass("Passphrase: ")
				if err != nil {
					return err
				}
				again, err := readPass("Confirm passphrase: ")
				if err != nil {
					return err
				}
				if pass != again {
					return fmt.Errorf("passphrases do not match")
				}
			}
			if *validate || *addFPR {
				if _, err := bip39.Validate(pass); err != nil {
					if *addFPR {
						return fmt.Errorf("--add-fpr needs a valid BIP-39 mnemonic: %w", err)
					}
					return fmt.Errorf("%w\n(generate one with --passgen, or pass --validate-bip39=false "+
						"to accept an arbitrary passphrase)", err)
				}
			}
			if *addFPR {
				fpr, err := xfp.FromMnemonic(pass)
				if err != nil {
					return err
				}
				keyFPR = fpr
				fmt.Fprintf(os.Stderr, "passphrase KEYFPR: %s (printed on the cover sheet)\n", fpr)
			}
		}
		var err error
		blob, err = sevenz.Encrypt(*name, blob, pass, nil)
		if err != nil {
			return err
		}
		*name += ".7z"
		container = "7z-aes256"
	}

	profile := layout.Default()
	profile.Instructions = *instructions
	profile.Version = *qrVersion
	psize, err := profile.PayloadSize()
	if err != nil {
		return err
	}
	perPage, err := layout.PerPage(profile)
	if err != nil {
		return err
	}
	d, err := doc.Build(blob, doc.Params{Name: *name, PayloadSize: psize, LossFrac: *loss,
		Container: container, KeyFPR: keyFPR, FillTo: perPage})
	if err != nil {
		return err
	}
	if d.Meta.Name != *name {
		fmt.Fprintf(os.Stderr, "warning: file name shortened to %q to fit the %d-byte metadata block "+
			"(the name is advisory; content and SHA-256 are unaffected)\n", d.Meta.Name, psize)
	}
	opts := layout.Options{Comment: *comment, Generator: version,
		ArkrecSHA: fmt.Sprintf("%x", sha256.Sum256(paperark.ArkrecSource))}
	if *archive {
		opts.DecoderSrc = paperark.ArkrecSource
	}
	pdfBytes, err := layout.Render(d, profile, opts)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, pdfBytes, 0o644); err != nil {
		return err
	}
	fmt.Printf("%s: %d bytes -> %d data + %d parity shards in %d group(s), DOCID %s\n",
		in, d.Meta.Len, d.K, d.M, len(d.Groups), d.DocID)
	if container != "" {
		fmt.Printf("encrypted: standard 7z AES-256 container; any stock 7-Zip can decrypt the restored file\n")
	}
	if len(d.Groups) == 1 {
		fmt.Printf("%s: written; ANY %d of %d codes restore the file (lose up to %d)\n",
			*out, d.K, d.K+d.M, d.M)
	} else if tol, err := layout.PageLossTolerance(d, profile); err == nil {
		fmt.Printf("%s: written; per-group K-of-N recovery; you can lose ANY %d entire pages\n", *out, tol)
	}
	if !*noSelfTest {
		if err := selfTest(d, profile, blob, *out); err != nil {
			return fmt.Errorf("self-test FAILED (artifact may not restore): %w\n"+
				"  re-run with --no-self-test to write it anyway, and please report this", err)
		}
	}
	return nil
}

// selfTest decodes the just-written backup and confirms the PAYLOAD reconstructs to the original bytes
// while leaving the redundancy almost intact. "Reconstructs" alone is a hollow check - parity always
// bails it out on a clean render - so the gate also requires the decode to consume <= maxParityUseFrac
// of the parity budget (see verifyReconstruct). Two tiers:
//
//	tier 1 (always, pure Go): re-render the shard matrices to a clean raster (layout.RenderRasters) and
//	        decode. Validates the data chain (encoding/sharding/RS) with zero dependencies.
//	tier 2 (if mutool/pdftoppm is installed): rasterize the ACTUAL written PDF and decode. Validates the
//	        real artifact - the PDF writer's QR drawing, page geometry, and print sizing - which tier 1
//	        bypasses.
//
// The embedded decoder and zbar (if installed) are both hard gates at the maxMissFrac threshold; the
// generous 5%-of-total-codes budget keeps zbar's real-raster misses (~3% on dense pages, far less here)
// safely under the limit, so a good backup is not blocked. arkrec (if a C compiler is present) is an
// advisory cross-check of the printed tool-independent recovery path.
func selfTest(d *doc.Document, profile layout.Profile, blob []byte, pdfPath string) error {
	total := len(d.Shards)

	// tier 1: pure-Go matrix proxy
	pages, err := layout.RenderRasters(d, profile, 8)
	if err != nil {
		return fmt.Errorf("render rasters: %w", err)
	}
	lines, err := embeddedLines(pages)
	if err != nil {
		return fmt.Errorf("embedded decode: %w", err)
	}
	if err := verifyReconstruct("matrix/embedded", lines, d.DocID, blob, total, d.M, true); err != nil {
		return err
	}
	if _, err := exec.LookPath("zbarimg"); err == nil {
		if zl, err := zbarLines(pages); err == nil {
			if err := verifyReconstruct("matrix/zbar", zl, d.DocID, blob, total, d.M, true); err != nil {
				return err
			}
		}
	}
	// advisory: the POSIX-shell-only recovery path (no binary, no RS) on the same clean lines
	bashRecover(lines, d.DocID, blob)

	// tier 2: real PDF raster (catches PDF-writer / rasterization / sizing bugs tier 1 can't)
	return selfTestPDF(pdfPath, d.DocID, blob, total, d.M)
}

// bashRecoverScript reconstructs the payload from decoded PA1 lines using ONLY POSIX shell + coreutils.
// File content is exactly the :D shards - the metadata is a separate type (:M), so no skip is needed.
// Because GRP and IDX are zero-padded, a plain lexical sort orders the :D shards by (group, index) =
// content order. LEN comes from the page FOOTER (printed on every page), not the metadata shard. No
// Reed-Solomon: every CONTENT data shard must be present. $1 = lines file, $2 = DOCID, $3 = LEN.
// This is the exact procedure printed on the cover sheet and page footer.
const bashRecoverScript = `set -eu
QRS="$1"; DOC="$2"; LEN="$3"
sort -u "$QRS" | grep -E "^PA1:$DOC:G[0-9.]+:D" | cut -d: -f6 | base32 -d | head -c "$LEN"`

// bashReconstruct writes the decoded lines to a temp file and runs bashRecoverScript, returning the
// reconstructed bytes. len is the blob length (printed in the page footer). Used by the self-test tier
// and its test.
func bashReconstruct(lines []string, docID string, blobLen int) ([]byte, error) {
	dir, err := os.MkdirTemp("", "paperark-bash")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	qrs := filepath.Join(dir, "qrs.txt")
	if err := os.WriteFile(qrs, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		return nil, err
	}
	return exec.Command("sh", "-c", bashRecoverScript, "paperark", qrs, docID, strconv.Itoa(blobLen)).Output()
}

// bashRecover validates the POSIX-shell-only recovery procedure (the lowest recovery tier: no paperark
// binary, no C compiler, no Reed-Solomon - just coreutils). Advisory; needs base32. Because it has no
// parity, it relies on every data shard being present, which the clean matrix render guarantees.
func bashRecover(lines []string, docID string, blob []byte) {
	const label = "matrix/embedded+bash"
	if _, err := exec.LookPath("base32"); err != nil {
		fmt.Fprintf(os.Stderr, "self-test [%s]: skipped - base32 not installed\n", label)
		return
	}
	out, err := bashReconstruct(lines, docID, len(blob))
	if err != nil {
		fmt.Fprintf(os.Stderr, "self-test [%s]: advisory - bash recovery failed: %v\n", label, err)
		return
	}
	if bytes.Equal(out, blob) {
		fmt.Printf("self-test [%s]: OK - reconstructed with POSIX shell + base32 (no binary, no RS)\n", label)
	} else {
		fmt.Fprintf(os.Stderr, "self-test [%s]: advisory - bash output differs (%d vs %d bytes)\n", label, len(out), len(blob))
	}
}

// maxMissFrac caps the fraction of the TOTAL printed codes a clean self-test decode may fail to read.
// Mere reconstruction is not enough: with K-of-N, parity silently masks a marginally-decodable artifact,
// so a "reconstructed?" check always passes on a clean render and tells us nothing. We instead require
// the decoder to read at least (1 - maxMissFrac) of the codes - on a perfect digital render it should
// read ~all of them. Missing more than 5% of the codes means too little margin survives for real-world
// print/scan loss. (Threshold is of TOTAL codes, not the parity budget - e.g. 1020 codes -> <=51 missed.)
const maxMissFrac = 0.05

// verifyReconstruct reconstructs the docID document from the decoded lines and checks it equals blob AND
// that the decoder missed <= maxMissFrac of the total codes. When gate is true a failure is returned;
// otherwise it is reported as an advisory. parity is shown for context (how many codes may be lost).
func verifyReconstruct(engine string, lines []string, docID string, blob []byte, total, parity int, gate bool) error {
	got, read, err := assembleDoc(strings.Join(lines, "\n"), docID)
	ok := err == nil && bytes.Equal(got, blob)
	missed := total - read
	if missed < 0 {
		missed = 0
	}
	pct := 0.0
	if total > 0 {
		pct = float64(missed) / float64(total) * 100
	}
	overBudget := ok && pct > maxMissFrac*100

	if ok && !overBudget {
		fmt.Printf("self-test [%-15s]: OK - read %d/%d codes (%d missed, %.1f%%, limit %.0f%%; %d parity available)\n",
			engine, read, total, missed, pct, maxMissFrac*100, parity)
		return nil
	}
	var reason string
	switch {
	case !ok && err != nil:
		reason = fmt.Sprintf("did not reconstruct (read %d/%d codes): %v", read, total, err)
	case !ok:
		reason = fmt.Sprintf("reconstructed bytes differ from input (read %d/%d codes)", read, total)
	default: // over budget
		reason = fmt.Sprintf("read only %d/%d codes (%d missed, %.1f%% > %.0f%% limit) - "+
			"too little margin left for real print/scan loss", read, total, missed, pct, maxMissFrac*100)
	}
	if gate {
		return fmt.Errorf("%s: %s", engine, reason)
	}
	fmt.Fprintf(os.Stderr, "self-test [%-15s]: advisory - %s\n", engine, reason)
	return nil
}

// selfTestPDF rasterizes the actual written PDF (if a rasterizer is available) and verifies the real
// artifact decodes. Embedded and zbar are both hard gates at the <=maxMissFrac threshold; arkrec is an
// advisory cross-check. No rasterizer -> skip with a note.
func selfTestPDF(pdfPath, docID string, blob []byte, total, parity int) error {
	dir, err := os.MkdirTemp("", "paperark-pdfraster")
	if err != nil {
		return nil // self-test is best-effort for the optional tier
	}
	defer os.RemoveAll(dir)
	raster, pngs, err := rasterizePDF(pdfPath, dir)
	if raster == "" {
		fmt.Fprintln(os.Stderr, "self-test [pdf-raster ]: skipped - install mutool or pdftoppm to also verify the real PDF")
		return nil
	}
	if err != nil {
		return fmt.Errorf("pdf-raster (%s): %w", raster, err)
	}
	fmt.Printf("self-test: verifying the real PDF (%d page(s) rasterized with %s)\n", len(pngs), raster)
	var lines []string
	for _, p := range pngs {
		f, err := os.Open(p)
		if err != nil {
			return fmt.Errorf("pdf-raster: %w", err)
		}
		l, err := qr.DecodeImageReader(f)
		f.Close()
		if err != nil {
			return fmt.Errorf("pdf-raster decode: %w", err)
		}
		lines = append(lines, l...)
	}
	if err := verifyReconstruct("pdf/embedded", lines, docID, blob, total, parity, true); err != nil {
		return err
	}
	if _, err := exec.LookPath("zbarimg"); err == nil {
		var zl []string
		for _, p := range pngs {
			o, _ := exec.Command("zbarimg", "--raw", "-q", "-Sdisable", "-Sqrcode.enable", p).Output()
			for _, l := range strings.Split(string(o), "\n") {
				if l = strings.TrimSpace(l); l != "" {
					zl = append(zl, l)
				}
			}
		}
		if err := verifyReconstruct("pdf/zbar", zl, docID, blob, total, parity, true); err != nil {
			return err
		}
		// tool-independent path: zbar lines -> the printed C reference decoder (arkrec.c)
		arkrecVerify(zl, docID, blob, total, parity)
	}
	return nil
}

// arkrecVerify exercises the printed recovery path with NO Go reconstruction: it builds the embedded
// arkrec.c reference decoder with a C compiler and feeds it the zbar-decoded lines, confirming the C
// decoder reconstructs the payload too. Advisory only (depends on a C compiler + zbar); a different
// reconstructor than doc.Assemble, so it cross-checks the artifact against the tool users fall back to.
func arkrecVerify(lines []string, docID string, blob []byte, total, parity int) {
	const label = "pdf/zbar+arkrec"
	cc := ""
	for _, c := range []string{"cc", "gcc", "clang"} {
		if _, err := exec.LookPath(c); err == nil {
			cc = c
			break
		}
	}
	if cc == "" {
		fmt.Fprintf(os.Stderr, "self-test [%-15s]: skipped - no C compiler (cc/gcc/clang) to build the reference decoder\n", label)
		return
	}
	dir, err := os.MkdirTemp("", "paperark-arkrec")
	if err != nil {
		return
	}
	defer os.RemoveAll(dir)
	src, bin := filepath.Join(dir, "arkrec.c"), filepath.Join(dir, "arkrec")
	if err := os.WriteFile(src, paperark.ArkrecSource, 0o644); err != nil {
		return
	}
	if out, err := exec.Command(cc, src, "-o", bin).CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "self-test [%-15s]: skipped - reference decoder build failed: %v\n%s", label, err, out)
		return
	}
	// feed only this document's lines so arkrec reconstructs the payload (an --archive scan also carries
	// the arkrec.c.gz appendix codes, a different DocID).
	var keep []string
	prefix := "PA1:" + docID + ":"
	for _, l := range lines {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(l)), prefix) {
			keep = append(keep, l)
		}
	}
	shards, _ := doc.ParseLines(strings.NewReader(strings.Join(keep, "\n")))
	read := 0
	for _, s := range shards {
		if s.DocID == docID {
			read++
		}
	}
	missed := total - read
	if missed < 0 {
		missed = 0
	}
	pct := 0.0
	if total > 0 {
		pct = float64(missed) / float64(total) * 100
	}
	lf, of := filepath.Join(dir, "lines.txt"), filepath.Join(dir, "out.bin")
	if err := os.WriteFile(lf, []byte(strings.Join(keep, "\n")+"\n"), 0o644); err != nil {
		return
	}
	if out, err := exec.Command(bin, of, lf).CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "self-test [%-15s]: advisory - reference decoder did not reconstruct (%d/%d codes): %v\n",
			label, read, total, strings.TrimSpace(lastLine(out)))
		return
	}
	got, err := os.ReadFile(of)
	switch {
	case err != nil || !bytes.Equal(got, blob):
		fmt.Fprintf(os.Stderr, "self-test [%-15s]: advisory - reference decoder output differs from input (read %d/%d codes)\n", label, read, total)
	case pct > maxMissFrac*100:
		fmt.Fprintf(os.Stderr, "self-test [%-15s]: advisory - reconstructed but missed %d/%d codes (%.1f%% > %.0f%% limit)\n",
			label, missed, total, pct, maxMissFrac*100)
	default:
		fmt.Printf("self-test [%-15s]: OK - C reference decoder: read %d/%d codes (%d missed, %.1f%%)\n",
			label, read, total, missed, pct)
	}
}

// lastLine returns the last non-empty line of b (for terse error reporting).
func lastLine(b []byte) string {
	ls := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	return ls[len(ls)-1]
}

// rasterizePDF renders pdfPath to one PNG per page in dir at 300 DPI, preferring mutool then pdftoppm.
// Returns the tool used ("" if none available) and the page PNG paths.
func rasterizePDF(pdfPath, dir string) (string, []string, error) {
	if _, err := exec.LookPath("mutool"); err == nil {
		out := filepath.Join(dir, "p-%d.png")
		if err := exec.Command("mutool", "draw", "-r", "300", "-o", out, pdfPath).Run(); err != nil {
			return "mutool", nil, err
		}
		pngs, _ := filepath.Glob(filepath.Join(dir, "p-*.png"))
		return "mutool", pngs, nil
	}
	if _, err := exec.LookPath("pdftoppm"); err == nil {
		if err := exec.Command("pdftoppm", "-png", "-r", "300", pdfPath, filepath.Join(dir, "p")).Run(); err != nil {
			return "pdftoppm", nil, err
		}
		pngs, _ := filepath.Glob(filepath.Join(dir, "p-*.png"))
		return "pdftoppm", pngs, nil
	}
	return "", nil, nil
}

// embeddedLines decodes every page with paperark's own (gozxing union) decoder.
func embeddedLines(pages []*image.Gray) ([]string, error) {
	var out []string
	for _, pg := range pages {
		l, err := qr.DecodeImage(pg)
		if err != nil {
			return nil, err
		}
		out = append(out, l...)
	}
	return out, nil
}

// zbarLines writes each page to a temp PNG and decodes it with zbarimg (the reference external decoder).
func zbarLines(pages []*image.Gray) ([]string, error) {
	dir, err := os.MkdirTemp("", "paperark-selftest")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	var out []string
	for i, pg := range pages {
		p := filepath.Join(dir, fmt.Sprintf("p%03d.png", i))
		f, err := os.Create(p)
		if err != nil {
			return nil, err
		}
		err = png.Encode(f, pg)
		f.Close()
		if err != nil {
			return nil, err
		}
		// non-zero exit (e.g. a page with no symbols) is not fatal; use whatever decoded.
		o, _ := exec.Command("zbarimg", "--raw", "-q", "-Sdisable", "-Sqrcode.enable", p).Output()
		for _, l := range strings.Split(string(o), "\n") {
			if l = strings.TrimSpace(l); l != "" {
				out = append(out, l)
			}
		}
	}
	return out, nil
}

// assembleDoc parses scanned lines, keeps the shards of docID, reconstructs the blob, and returns it
// with the count of CRC-valid shards used.
func assembleDoc(text, docID string) ([]byte, int, error) {
	all, _ := doc.ParseLines(strings.NewReader(text))
	var gs []shardT
	for _, s := range all {
		if s.DocID == docID {
			gs = append(gs, s)
		}
	}
	blob, _, err := doc.Assemble(gs)
	return blob, len(gs), err
}

// collectLines gathers one-QR-per-line text from image files (built-in or external decoder) and
// an optional pre-scanned lines file.
func collectLines(images []string, linesFile, decoderCmd string) (string, error) {
	var b strings.Builder
	for _, path := range images {
		var lines []string
		var err error
		if decoderCmd != "" {
			// non-zero exit is a warning, not fatal: decoders like zbarimg exit 4 on a page
			// with no symbols (the cover sheet); whatever stdout produced is still used
			out, cmdErr := exec.Command("sh", "-c", decoderCmd+` "$1"`, "decoder", path).Output()
			if cmdErr != nil {
				fmt.Fprintf(os.Stderr, "warning: %s: decoder command: %v\n", path, cmdErr)
			}
			lines = strings.Split(string(out), "\n")
		} else {
			f, err2 := os.Open(path)
			if err2 != nil {
				return "", err2
			}
			lines, err = qr.DecodeImageReader(f)
			f.Close()
			if err != nil {
				return "", fmt.Errorf("%s: %w", path, err)
			}
		}
		n := 0
		for _, l := range lines {
			if l = strings.TrimSpace(l); l != "" {
				b.WriteString(l + "\n")
				n++
			}
		}
		fmt.Fprintf(os.Stderr, "%s: %d codes\n", path, n)
	}
	if linesFile != "" {
		data, err := os.ReadFile(linesFile)
		if err != nil {
			return "", err
		}
		b.Write(data)
		b.WriteString("\n")
	}
	return b.String(), nil
}

type shardT = shard.Shard

func writeSide(out, docID string, blob []byte, meta doc.Meta) error {
	path := out + "." + docID + "." + meta.Name
	if err := os.WriteFile(path, blob, 0o644); err != nil {
		return err
	}
	fmt.Printf("%s: side document %s (%q, %d bytes) written\n", path, docID, meta.Name, meta.Len)
	return nil
}

func cmdRestore(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ExitOnError)
	lines := fs.String("lines", "", "text file with one scanned QR line per row")
	out := fs.String("o", "", "output file path (required)")
	decrypt := fs.Bool("decrypt", false, "decrypt a 7z-contained document (passphrase prompted)")
	passFile := fs.String("passphrase-file", "", "read the decryption passphrase from this file (implies --decrypt; for scripting)")
	decoderCmd := fs.String("decoder-cmd", "", "external QR decoder command (image path appended)")
	interactive := fs.Bool("interactive", false, "scan codes live from stdin with a running tally (USB HID scanner)")
	fs.Parse(args)
	if *out == "" {
		return fmt.Errorf("need -o <file>")
	}
	if *passFile != "" {
		*decrypt = true
	}
	var text string
	var err error
	if *interactive {
		if *lines != "" || fs.NArg() > 0 {
			return fmt.Errorf("--interactive reads scans from stdin; do not pass --lines or image files")
		}
		text, err = interactiveCollect()
	} else {
		if *lines == "" && fs.NArg() == 0 {
			return fmt.Errorf("need at least one input (--lines, scan images, or --interactive)")
		}
		text, err = collectLines(fs.Args(), *lines, *decoderCmd)
		if err == nil {
			text = zbarFallback(text, fs.Args(), *lines, *decoderCmd)
		}
	}
	if err != nil {
		return err
	}
	return restoreText(text, *out, *decrypt, *passFile)
}

// zbarFallback supplements the built-in decode with zbarimg when the built-in result is short of a full
// document and zbarimg is installed. The built-in decoder (gozxing) is unreliable below ~300 DPI; zbar
// reads the same scans where it cannot (calibration run 024). Only triggers for the built-in image path
// (no explicit --decoder-cmd) with image inputs; the union of both decoders is returned.
func zbarFallback(text string, images []string, linesFile, decoderCmd string) string {
	if decoderCmd != "" || len(images) == 0 || primaryComplete(text) {
		return text
	}
	if _, err := exec.LookPath("zbarimg"); err != nil {
		return text
	}
	fmt.Fprintln(os.Stderr, "built-in decode incomplete; retrying with zbarimg...")
	zt, err := collectLines(images, linesFile, "zbarimg --raw -q")
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: zbar fallback: %v\n", err)
		return text
	}
	return text + "\n" + zt
}

// summarize renders a one-line per-group tally for the deduplicated shards of a SINGLE document
// ("G1 6/6  G2 4/7(+3)"). K is known only once a data shard of the group has been seen; until then the
// group shows "?/?". A "+n" suffix marks how many more codes that group still needs.
func summarize(shards []shardT) string {
	if len(shards) == 0 {
		return "no codes yet"
	}
	ng := shards[0].GrpCnt
	type tally struct{ k, have int }
	t := make([]tally, ng+1)
	for _, s := range shards {
		if s.Grp < 1 || s.Grp > ng {
			continue
		}
		if s.Type == shard.Data {
			t[s.Grp].k = s.Cnt
		}
		t[s.Grp].have++
	}
	var b strings.Builder
	for g := 1; g <= ng; g++ {
		if g > 1 {
			b.WriteByte(' ')
		}
		if t[g].k == 0 {
			fmt.Fprintf(&b, "G%d %d/?", g, t[g].have)
		} else if t[g].have >= t[g].k {
			fmt.Fprintf(&b, "G%d %d/%d", g, t[g].have, t[g].k)
		} else {
			fmt.Fprintf(&b, "G%d %d/%d(+%d)", g, t[g].have, t[g].k, t[g].k-t[g].have)
		}
	}
	return b.String()
}

// primaryComplete reports whether the collected scans already reconstruct the PAYLOAD document - the
// authoritative test: a successful Assemble of some DocID whose name is not the arkrec.c decoder side
// document. (With --archive backups the decoder doc is interleaved too; completing it does not mean the
// payload is recoverable, and a binary-driven restore never needs the decoder anyway.)
func primaryComplete(text string) bool {
	shards, _ := doc.ParseLines(strings.NewReader(text))
	groups := map[string][]shardT{}
	for _, s := range shards {
		groups[s.DocID] = append(groups[s.DocID], s)
	}
	for _, gs := range groups {
		if _, m, err := doc.Assemble(gs); err == nil && m.Name != "arkrec.c.gz" {
			return true
		}
	}
	return false
}

// interactiveCollect streams scanned lines from stdin (a USB HID scanner types one PA1 line + Enter
// per code), echoing a running tally. Junk and duplicate codes are reported and skipped. It announces
// completion once enough codes are in to reconstruct, then keeps accepting extra codes for redundancy
// until Ctrl-D, returning everything collected.
func interactiveCollect() (string, error) {
	w := os.Stderr
	fmt.Fprintln(w, "paperark interactive restore - scan codes now (one QR at a time).")
	fmt.Fprintln(w, "each accepted code updates the tally; junk and duplicates are skipped.")
	fmt.Fprintln(w, "scanning stops automatically once enough codes are in; Ctrl-D finishes early.")
	var b strings.Builder
	seen := map[string]bool{}
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 0, 64*1024), 64*1024)
	accepted := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		s, err := shard.Parse(line)
		if err != nil {
			fmt.Fprintf(w, "  [skip] %v\n", err)
			continue
		}
		key := fmt.Sprintf("%s|%d|%c|%d", s.DocID, s.Grp, byte(s.Type), s.Idx)
		if seen[key] {
			fmt.Fprintf(w, "  [dup]  %s G%d %c%d\n", s.DocID, s.Grp, byte(s.Type), s.Idx)
			continue
		}
		seen[key] = true
		b.WriteString(line + "\n")
		accepted++
		text := b.String()
		shards, _ := doc.ParseLines(strings.NewReader(text))
		fmt.Fprintf(w, "  [%2d] +%s G%d %c%d | %s\n", accepted, s.DocID, s.Grp, byte(s.Type), s.Idx, summarize(shards))
		if primaryComplete(text) {
			fmt.Fprintln(w, "  [COMPLETE] enough codes to reconstruct - stopping.")
			return text, nil
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	fmt.Fprintln(w)
	return b.String(), nil
}

// restoreText turns collected scan lines into the output file, decrypting if requested. passFile, if
// set, supplies the decryption passphrase instead of prompting (for scripting).
func restoreText(text, out string, decrypt bool, passFile string) error {
	allShards, errs := doc.ParseLines(strings.NewReader(text))
	for _, e := range errs {
		fmt.Fprintf(os.Stderr, "warning: %v\n", e)
	}

	// scans of an --archive backup carry TWO documents: the payload and the arkrec.c.gz decoder.
	// Group by DOCID, restore each, treat the first non-decoder document as the primary output.
	groups := map[string][]shardT{}
	var order []string
	for _, s := range allShards {
		if _, ok := groups[s.DocID]; !ok {
			order = append(order, s.DocID)
		}
		groups[s.DocID] = append(groups[s.DocID], s)
	}
	var blob []byte
	var meta doc.Meta
	primary := ""
	for _, id := range order {
		b, m, err := doc.Assemble(groups[id])
		if err != nil {
			if len(order) == 1 {
				return err
			}
			fmt.Fprintf(os.Stderr, "warning: document %s: %v\n", id, err)
			continue
		}
		if primary == "" || (meta.Name == "arkrec.c.gz" && m.Name != "arkrec.c.gz") {
			if primary != "" { // demote previous (decoder) doc to a side file
				if err := writeSide(out, primary, blob, meta); err != nil {
					return err
				}
			}
			blob, meta, primary = b, m, id
			continue
		}
		if err := writeSide(out, id, b, m); err != nil {
			return err
		}
	}
	if primary == "" {
		return fmt.Errorf("no document could be restored")
	}
	fmt.Printf("restored %q, %d bytes, SHA-256 verified (%s...)\n", meta.Name, meta.Len, meta.SHA256[:16])
	if meta.KeyFPR != "" {
		fmt.Printf("passphrase KEYFPR on file: %s (compare on your signer before typing the passphrase)\n", meta.KeyFPR)
	}

	if meta.Container == "7z-aes256" {
		if !decrypt {
			if err := os.WriteFile(out, blob, 0o644); err != nil {
				return err
			}
			fmt.Printf("%s: written as a 7z archive - decrypt with `7z x %s` or rerun with --decrypt\n", out, out)
			return nil
		}
		var pass string
		var err error
		if passFile != "" {
			pass, err = readPassFile(passFile)
		} else {
			pass, err = readPass("Passphrase: ")
		}
		if err != nil {
			return err
		}
		name, plain, err := sevenz.Decrypt(blob, pass)
		if err != nil {
			return err
		}
		if err := os.WriteFile(out, plain, 0o644); err != nil {
			return err
		}
		fmt.Printf("%s: decrypted %q, %d bytes\n", out, name, len(plain))
		return nil
	}
	if err := os.WriteFile(out, blob, 0o644); err != nil {
		return err
	}
	fmt.Printf("%s: written\n", out)
	return nil
}
