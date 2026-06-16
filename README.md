# paperark

Back up small, important data (keys, recovery documents, encrypted archives) to PAPER as QR codes,
with a hard redundancy guarantee and a recovery path that does not depend on this software surviving.

paper + ark: the vessel that carries its contents through the flood.

## Status

Early development. The on-paper format is NOT frozen yet - do not use for real backups until v0.1.

## Why another paper-backup tool

Existing tools get parts of this right, but none combines:

- A real erasure guarantee: restore succeeds from ANY K of N printed codes (systematic Reed-Solomon
  across codes), with the loss budget stated in plain words on the artifact - not "print extra copies
  and hope".
- Lossless, compact, deterministic output: vector PDF, ~10-100 KB per page, byte-identical for the
  same input.
- One static binary for backup AND restore (Linux/macOS/Windows), with QR decoding built in - no
  external scanner software required.
- Tool-independent recovery, designed for a 20+ year horizon: the format specification and a ~400-line
  C89 reference decoder are PRINTED ON the backup itself. Recovery needs any QR reader of the era
  (a $15 USB scanner works), any C compiler, and standard tools (sha256sum, gunzip, 7-Zip) - never
  this binary, never a package registry.
- No bespoke cryptography: optional encryption wraps input in a STANDARD 7z AES-256 container that any
  stock 7-Zip opens; or bring your own pre-encrypted blob (gpg, age, anything).
- A self-test you can trust: every backup is decoded and must reconstruct before paperark reports
  success - a hard gate, on by default. It re-renders the codes and decodes them with the embedded
  decoder (always, pure Go), and - if mutool or pdftoppm is installed - also rasterizes and decodes the
  ACTUAL written PDF. zbar (if present) runs as an advisory cross-check, and with a C compiler the
  printed arkrec.c reference decoder is built and run too - so the full tool-independent recovery path
  (any QR reader -> the C decoder) is verified before you trust the backup. The gate is strict: it is
  not enough that the file reconstructs (parity would always bail that out on a clean render) - at least
  95% of the codes must decode, so the redundancy stays nearly intact and real print/scan loss still has
  margin to work with.

## Design in one paragraph

The input blob (optionally a 7z-AES container) is split into K data shards, extended with M parity
shards (systematic Reed-Solomon over GF(256), any K of N recover), and each shard becomes one QR code
carrying a single text line: `PA1:<DOCID>:<TYPE><IDX>.<CNT>:<CRC32>:<BASE32-PAYLOAD>`. The line uses
only scanner-safe characters, so any QR reader in any era returns clean text. Per-shard CRC32 (over
header fields AND payload) converts damage into located erasures, which is what makes a small
erasure-only decoder sufficient. DOCID is the first 8 hex chars of SHA-256 of the blob, so the
recovered file self-verifies against the id stamped on every sheet, copies of the same document pool
their scans at restore time, and output is fully deterministic. Pages carry a cover sheet with the
complete restore procedure, shuffled/interleaved codes so a lost page spreads thin, and an appendix
with the format spec and the reference decoder (as checksummed source text and as QR codes).

## Density vs scan margins (--qr-version)

The default symbol is QR version 13 at error correction Q, laid out 4x6 = 24 codes per A4 page
(~0.52 mm modules, ~4.5 KB of data per page). The vertical gap between codes is kept close to the
horizontal gap, so the grid fits six rows instead of five with only a ~6% smaller module than a
five-row page - a 20% density gain (one in six sheets saved) for almost no scan-margin cost, and
still above the 0.51 mm module that reads cleanly on a real USB barcode scanner.

`--qr-version 15` keeps the 4x5 = 20 grid (its symbol is too tall for a sixth row above the 0.5 mm
floor) but packs more bytes into each code, so it carries slightly more data per page (~4.6 KB) at a
0.51 mm module - the print-scan rig (see docs/design-v1.0.md, Section 7.2) shows that size spends the
BUILT-IN decoder's worst-case 300 DPI margin, so pair V15 with 600 DPI scans or zbar-based restore. The format
is version-agnostic: restore reads any version, and external decoders (zbar etc.) read all of them
with full margin either way.

## Recovery tiers (printed on every backup)

1. `paperark restore scans/*.png` - the binary. Its built-in decoder is reliable from ~300 DPI; if a
   scan is marginal and `zbarimg` is installed, the binary uses it automatically as a fallback.
2. Any cheap USB 2D barcode scanner -> text file -> printed ~400-line C reference decoder (arkrec.c).
3. Any camera + any QR software -> same text file -> same decoder.
4. The printed format specification - reimplement from scratch.

Scan at 300 DPI or higher for the built-in decoder; below that, install zbar (`zbarimg`) - it is picked
up automatically - or pass `--decoder-cmd "zbarimg --raw -q"`.

## Recover with coreutils only (no paperark, no compiler)

If all you have is a QR reader and a shell, you can still get the file back. The payload is plain
Base32 in `PA1:` lines (every payload is a whole number of 8-char groups, so stock `base32 -d` decodes
it), and GRP/IDX are zero-padded so a plain `sort` puts the data shards in file order - no `awk`. File
content is exactly the `:D` shards; the metadata is a separate type (`:M`), so nothing needs skipping.
The footer of every page is a self-contained recovery kit: a SOURCES line (where to get paperark and
the SHA-256 of `arkrec.c`), a META line with DOC, LEN, GEOM, KEYFPR and the container flag, a DOC-SHA256
line (the file's SHA-256, for verification), and the exact RECOVER command shown below with this
document's DOCID and LEN already baked in - so this works even if the cover sheet and the metadata page
are both lost. This path has NO Reed-Solomon, so it needs every DATA code present (no lost pages); for
damaged scans use the binary or `arkrec.c`, which do recover from parity.

```sh
# 1. read every code into a text file (any QR reader; zbar shown). One PA1:... record per line.
zbarimg --raw -q scans/*.png > qrs.txt
cut -d: -f2 qrs.txt | sort | uniq -c            # list document(s) by DOCID and how many codes you have

DOC=C62FB2A4 ; LEN=3000                          # from the META line in the footer of every page

# 2. reconstruct: the :D shards (file content) in file order, Base32-decoded:
sort -u qrs.txt | grep -E "^PA1:$DOC:G[0-9.]+:D" | cut -d: -f6 | base32 -d | head -c $LEN > recovered

# 3. verify; decrypt if the footer names a container:
sha256sum recovered                              # first 8 hex must equal DOC
# 7z x recovered                                 # only if the footer says 7z-aes256
```

The metadata shard (type `:M`) carries the same facts plus the full SHA-256 and original name, should
you want them and it was scanned:

```sh
sort -u qrs.txt | grep -E "^PA1:$DOC:G[0-9.]+:M" | head -1 | cut -d: -f6 | base32 -d
#   PAPERARK 1 / NAME secret.bin / LEN 3000 / SHA256 <hex> / GEOM K=17 M=31 [/ CONTAINER 7z-aes256]
```

`paperark encode` self-tests this exact pipeline before reporting success (the `matrix/embedded+bash`
line), including a run with the metadata shard removed, so the procedure is verified against your build.

## Interactive recovery with a USB HID scanner

Cheap USB 2D scanner is another good alternative to scanner or digital camera, it works surprasingly well
and can be used for headless hosts, Raspberry-Pi for example. No calibration, just plug it to to USB as
keyboard, scanning codes will by typed to keyboard. Just start recovery as `paperark restore --interactive`
reads that stream live off stdin, so you just scan codes one at a time.

### Example:
```
# Start paperark in interactive mode (read coded from stdin)
paperark restore --interactive -o restore.txt          # add --decrypt for an encrypted backup
```

Each accepted code updates a running per-group tally (`G1 6/6  G2 4/7(+3)` - have/need, `+n` still missing,
`?` until a data code reveals the group size). Junk scans show `[skip]`, re-scans show `[dup]`; order does not
matter. It attempts a real reassembly after every code and STOPS the instant enough are in - you are never asked
to scan codes you do not need. Ctrl-D finishes early; an incomplete set then names the exact missing shards.

Notes: the scanner must append Enter/CR per scan (default on most; otherwise enable its CR/LF suffix via the
setup barcode in its manual). Red-laser units usually cannot read a screen - use a printout, or a phone-camera
QR app and paste the lines into a text file, then `paperark restore --lines lines.txt -o secret.txt`.

## License

MIT. See LICENSE.
