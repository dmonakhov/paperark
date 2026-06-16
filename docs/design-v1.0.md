# paperark - Design v1.0

This is the authoritative design document for paperark. It describes the system AS IMPLEMENTED and is
the single source of truth for future design changes. It is self-contained: everything needed to
understand or re-implement the format is here, with no reference to external notes.

paperark backs up a file to a printable PDF of QR codes, with a hard "any K of N codes" recovery
guarantee and a recovery path that does not depend on this software surviving. The vessel that carries
its contents through the flood: paper + ark.


## 1. Goals

- **G1 - Back up an arbitrary blob to a printable PDF of QR codes.** Target envelope 1 KB - 128 KB;
  supported to ~1 MB; hard format ceiling ~3 MB. The honest page count is shown before printing.
- **G2 - Hard redundancy guarantee.** Restore succeeds from ANY K of N printed codes (fixed-rate
  systematic Reed-Solomon), with a user-chosen loss budget (default: survive loss of any ~34% of
  codes, including whole pages). The exact guarantee is computed and printed on the artifact.
- **G3 - Self-contained restore.** Restore from scans (PNG/JPEG/TIFF) on Linux/macOS/Windows with ONE
  static binary and zero external programs.
- **G4 - Recovery without the binary, for a 20+ year horizon.** Any-era QR reader (a $15 USB 2D
  scanner, or any camera + any QR app) + the printed format spec + the printed ~475-line C reference
  decoder must suffice. No step of the format may require a non-reimplementable component. Encryption,
  when used, is a STANDARD container (7z) openable by the standard tools of any era - never bespoke.
- **G5 - Deterministic output.** Same input blob + parameters -> byte-identical PDF. (The optional
  `--encrypt` step uses a random salt/IV, so the `.7z` blob differs per run; G5 applies from the blob
  onward, and the printed SHA-256 is over the produced blob.)
- **G6 - Compact output.** Vector PDF, ~10-100 KB per page.

Non-goals: animated/air-gap transport; bespoke cryptography (v1 implements none); secret splitting
inside the tool (composable upstream); fountain/color codes; PDF rasterization on restore (restore
consumes raster scans - document `pdftoppm -r 300` for PDF input); multi-MB archives (wrong medium;
the tool warns and refuses above a configurable ceiling).


## 2. Architecture

One Go static binary (`paperark`) plus one C reference decoder (`ref/arkrec.c`, also printed as
appendix pages).

```
encode:
  input file
    -> [optional] 7z-AES-256 container   in-tree minimal writer; the blob on paper IS a standard .7z
                                         any 7-Zip opens; or --raw for pre-encrypted input
    -> [optional] gzip (DEFLATE)         stdlib; OFF by default (always off for encrypted/raw input)
    -> split into K data shards          1 shard = 1 QR payload
    -> RS encode -> M parity shards      systematic, GF(256); N = K + M (per group)
    -> per shard: header + CRC32 + Base32   scanner-safe charset, QR alphanumeric mode
    -> QR encode -> raw module matrix
    -> deterministic vector PDF          cover sheet + code pages + optional decoder appendix

restore:
  scan images (PNG/JPEG/TIFF)  OR  a text file of scanned lines  OR  live stdin (--interactive)
    -> QR decode (image path)            built-in union decoder; --decoder-cmd escape hatch (zbar, ...)
    -> header parse (case-folded), CRC gate   corrupt/mistyped shard -> located erasure
    -> RS reconstruct from any K shards per group
    -> [gunzip] -> verify SHA-256 -> output (.7z if encrypted; decrypt with paperark, 7z, or any tool)
```

Package layout (Go module `github.com/dmonakhov/paperark`):

```
cmd/paperark/      CLI: encode, restore (incl. --interactive), self-test
internal/shard/    PA1 line format: header, CRC-32, Base32
internal/doc/      document assembly: chunking, multi-group RS, metadata shard, interleave
internal/rs/       systematic Reed-Solomon over GF(256)
internal/sevenz/   minimal 7z-AES-256 writer/reader (stdlib crypto only)
internal/bip39/    BIP-39 mnemonic generate/validate (passphrase)
internal/xfp/      BIP-32 master fingerprint (KEYFPR) from a mnemonic
internal/qr/       QR encode; union decode pipeline; --decoder-cmd
internal/pdf/      deterministic PDF 1.4 writer (vector only, zero deps)
internal/layout/   cover sheet, code-page grid, appendix listing, footer; page-loss math
internal/refcheck/ builds ref/arkrec.c and asserts it matches the Go decoder
ref/arkrec.c       printed C89 reference decoder (single file, libc only, NO crypto)
testrig/           print-scan channel simulator (validation harness; not shipped on paper)
```


## 3. On-Paper Format

### 3.1 Shard line

Every QR carries exactly one shard as a single-line ASCII string:

```
PA1:<DOCID>:G<GRP>.<NGRP>:<D|P|M><IDX>.<CNT>:<CRC32>:<BASE32-PAYLOAD>
```

The charset is the SCANNER-SAFE subset `A-Z 0-9 - . :`. (`$ % * + /` and space are the
layout-sensitive HID-keyboard characters; `- . :` are the safe separators.) The payload is unpadded
RFC 4648 Base32 (`A-Z 2-7`). Everything stays inside QR alphanumeric mode for density, and any scanner
in any era returns clean text. Decoders MUST case-fold the whole line before parsing (Caps Lock
immunity).

- **`PA1`** - magic + format version. Also anchors the parser: anything before the magic (scanner
  AIM/Code-ID prefixes, stray characters) is skipped.
- **`G<GRP>.<NGRP>`** - the recovery group. A document is up to 99 INDEPENDENT Reed-Solomon groups of
  <= 255 shards each (the GF(256) limit). Single-group documents use `G1.1`. Always 6 colon fields - no
  variable grammar.
- **`<DOCID>`** - the first 8 hex chars of SHA-256 of the final sharded blob (post-container/post-gzip,
  the exact bytes split into shards). Derived, not random, which buys: (a) full determinism, and the
  shuffle seed IS the DOCID; (b) cross-copy pooling - re-prints of the same blob share an identical
  shard set, so scans of geographic copies A and B merge into one recovery pool; (c) a tool-free
  self-check that survives loss of the cover sheet - `sha256sum` of the recovered file must START with
  the DOCID stamped on every sheet; (d) distinct ciphertexts get distinct DOCIDs automatically.
- **`<D|P|M><IDX>.<CNT>`** - TYPE: D (data), P (parity), or M (the metadata block - group 1 data slot
  1; for Reed-Solomon it is an ordinary data shard, but the distinct letter lets a recovery tool tell
  metadata from file content by type alone). IDX.CNT count WITHIN the group. GRP and IDX are zero-padded
  (GRP to NGRP's width, IDX to CNT's), so a plain lexical `sort` orders shards by (group, index) =
  content order - the coreutils-only recovery needs no `awk` and no metadata skip (see 3.4). Because M
  takes group 1's data slot 1, group 1's D shards are numbered 2..K1.
- **`<CRC32>`** - 8 hex chars of CRC-32 (IEEE 802.3, the gzip/zip polynomial) over the canonical header
  prefix (DOCID, GROUP, TYPE, IDX, CNT) AND the payload bytes - not the payload alone. Covering the
  header means a mangled index/type (which would otherwise place a valid payload at the wrong RS
  position and corrupt silently) is detected exactly like payload damage. Any CRC failure -> the shard
  is discarded -> a clean ERASURE at a known position. This is what lets the reference decoder be
  erasure-only (no error-locating algorithm).

Restore dedups on (DOCID, GROUP, TYPE, IDX) and groups by (DOCID, CNT) with uniform-payload-length
enforcement, erroring loudly if the same DOCID appears with incompatible geometry.

**Density:** Base32-in-alphanumeric costs ~8.8 bits per source byte (vs ~10.7 for base64-in-byte-mode)
- ~18% denser while staying text-safe. Raw byte mode (8.0) is only ~10% better than Base32 and forfeits
tool-free recovery, so Base32 is the chosen point on the curve. The default V13-Q profile carries a
195-byte payload per code (a multiple of 5, so the unpadded Base32 is whole 8-char groups and decodes
with stock `base32 -d`).

### 3.2 Metadata shard

The metadata shard (type M - group 1, data slot 1) is the metadata block (parameters only, no
secrets), a small plain-text record:

```
PAPERARK 1
NAME <filename>
LEN <blob length>
SHA256 <64 hex>
GEOM K=<total data codes> M=<total parity codes>
[CONTAINER 7z-aes256]
[KEYFPR <8 hex>]
```

File content is the concatenation of group 1 data 2..K1, then group 2 data 1..K2, and so on,
truncated to LEN. Per-group geometry is NOT stored separately - it is inferred from the CNT fields of
any received shard of that group, so the metadata shard is not a single point of failure (and it is
itself RS-protected within group 1).

### 3.3 Per-page footer (the recovery kit)

Every code page carries a 4-line footer - the only text guaranteed present (even with
`--instructions none`), so that neither the cover sheet nor the metadata page is required to recover:

```
SOURCES  github.com/dmonakhov/paperark   arkrec.c sha256:<first 12 hex>   mirror:____
META    DOC=<id> LEN=<n> GEOM=K<k>/M<m> [KEYFPR=<x>] [7z-aes256] NAME=<file>
DOC-SHA256 <64 hex of the recovered file>, to restore without paperark:
$ sort -u qrs.txt | grep -E "^PA1:C62FB2A4:G[0-9.]+:D" | cut -d: -f6 | base32 -d | head -c 3000   page X/Y
```

`SOURCES` gives the project URL and a verifiable SHA-256 of the printed `arkrec.c`. `META` carries
everything the command and verification consume. `DOC-SHA256` gives 256-bit verification even when the
metadata shard and cover are gone (the DOCID alone is only a 32-bit check) and leads into the `RECOVER`
command: the exact coreutils command (3.4) with this document's real DOCID and LEN baked in, so it runs
as-is with no shell variables to fill - at most ~98 chars even for the largest input. The bottom-most
RECOVER line carries the right-aligned page index; on a multi-hundred-page backup the command grows
enough that the index moves up to the META line instead.

### 3.4 Coreutils-only recovery (no paperark, no compiler)

Because the payload is paddingless Base32 and GRP/IDX are zero-padded, the file is recoverable with a
shell and a QR reader alone:

```sh
zbarimg --raw -q scans/*.png > qrs.txt           # any QR reader; one PA1: line per code
DOC=...; LEN=...                                  # both from the footer META line
sort -u qrs.txt | grep -E "^PA1:$DOC:G[0-9.]+:D" | cut -d: -f6 | base32 -d | head -c $LEN > recovered
sha256sum recovered                               # first 8 hex must equal DOC
# 7z x recovered                                  # only if the footer says 7z-aes256
# sort -u qrs.txt | grep "^PA1:$DOC:G.*:M" | cut -d: -f6 | base32 -d   # the metadata header, if wanted
```

File content is exactly the `:D` shards; the metadata is the separate type `:M`, so the command needs
no skip. This path has NO Reed-Solomon, so it needs every DATA code present; for damaged
scans use the binary or `arkrec.c`, which recover from parity. `paperark encode` self-tests this exact
pipeline (including a run with the metadata shard removed) before reporting success.


## 4. Redundancy

- **Systematic Reed-Solomon over GF(256)**, polynomial 0x11D, systematic Vandermonde construction:
  build `V[r][c] = r^c` (n rows, k cols), multiply by the inverse of its top k x k square; rows 0..k-1
  carry data unchanged, the rest are parity. ANY k CRC-valid shards of a group recover that group. The
  construction is pinned in the printed spec and cross-checked against the implementation in CI.
- **One shard per QR, <= 255 shards per group.** Documents larger than one group split into up to 99
  groups (per-group data capacity chosen so `k + M(k) <= 255` at the requested loss fraction). Within
  EVERY group the hard guarantee holds: any K_g of its N_g codes restore that slice.
- **Interleave -> exact page-loss guarantee.** Codes are placed round-robin across groups, so each
  physical page holds a near-equal slice of every group. The layout computes the worst-case per-page
  per-group counts from the ACTUAL placement and prints a hard whole-page budget on the cover: "you can
  lose ANY X entire code pages of the Y". This upgrades the shuffle-and-hope model to a computed
  guarantee.
- **Loss budget.** Default M/K = 0.34 (survive ~34% loss). User-settable via `--loss F`, bounded
  `[0, 0.5]` (at 0.5, M = K, a 1:1 data:parity ratio). The cover sheet prints the computed budget in
  plain words.
- **Why GF(256) groups, not one global GF(2^16) group:** a 1 MB document under GF(2^16) would need
  K ~= 5300 -> O(K^3) matrix inversion and hundreds of MB of tables in the PRINTED decoder. The grouped
  design keeps `arkrec.c` a ~475-line GF(256) program. GF(2^16) remains a possible future format
  version, not needed for the stated envelope.


## 5. Encryption (offloaded to a standard container - no bespoke crypto)

The framework implements NO original encryption. A 20-year recovery story is strictly stronger when
decryption needs only the standard tools of the era; offloading also deletes the largest component a
printed reference decoder would otherwise carry (the AES/HMAC/KDF stack).

- **`--encrypt`** wraps the input in a STANDARD 7z AES-256 container via an in-tree minimal writer
  (`internal/sevenz`, stdlib `crypto/aes` + `crypto/sha256` only, no compression inside the container).
  The blob on paper IS a `.7z` that any stock 7-Zip / p7zip opens. The 7z AES KDF (iterated SHA-256 over
  the UTF-16-LE passphrase + salt) and container layout are public and multiply-implemented.
- **`--raw`** stores already-encrypted input (gpg, age, anything) untouched, recording only a hint
  string. This is the primary "bring your own crypto" workflow.
- **Restore** reproduces the `.7z` (or raw blob) and can decrypt 7z itself for convenience; the cover
  documents that any `7z x backup.7z` works.
- **Integrity** is offloaded too: the cover and footer print the SHA-256, verified with `sha256sum`. The
  printed decoder needs no SHA-256 implementation.

### 5.1 Passphrase: a valid 12-word BIP-39 mnemonic

The `--encrypt` passphrase MUST be a checksum-valid 12-word BIP-39 mnemonic: 128 bits of CSPRNG
entropy + the 4-bit checksum on the standard 2048-word list. At 128 bits, confidentiality rests on
passphrase entropy alone - exactly where a long-horizon design wants it, since KDF attack hardware
improves but 2^128 does not fall.

The passphrase is normalized to NOTHING: paperark rejects a non-canonical mnemonic (wrong case,
collapsed/extra whitespace) rather than silently folding it, so the validated string is byte-identical
to what actually encrypts (and to what stock 7-Zip will later expect). `paperark passgen` generates one;
validity gives entry-time checksum verification of a re-typed phrase on any wallet tool.

**KEYFPR (optional, cover + metadata).** The mnemonic's BIP-32 master fingerprint (XFP, 8 hex) can be
printed as `KEYFPR: XXXXXXXX`. paperark computes it from the mnemonic (`internal/xfp`); a holder
verifies a candidate passphrase by loading it into any signer/wallet and comparing the displayed XFP -
air-gapped, nothing typed into a host. Honest trade-off stated on the sheet: a printed KEYFPR is an
offline-guessing oracle, acceptable ONLY because the scheme mandates generated 128-bit mnemonics; never
print it for a human-chosen passphrase. The fingerprint is cover/metadata, not shard format, so a future
printing could switch to a hash-based fingerprint with zero format change.

**Splitting / derivation (documented, performed upstream - paperark stores only the printed token):**
SeedXOR 2-of-3 (split S into three valid 12-word parts A,B,C with S = A xor B xor C; write pairs onto
three geographic copies; any two recover, any one reveals nothing) - the standing split preference; or
BIP-85 derivation when a hardware-wallet master seed exists (the paper then stores zero secret material,
only the derivation path and the derived KEYFPR).


## 6. Compression

gzip (stdlib DEFLATE), default OFF: small secret payloads barely compress, and encrypted/raw input
never compresses. `--gzip` enables it for large compressible text. The printed decoder needs NO inflate
implementation: the recovered blob is a standard `.gz` and decompression is `gunzip`'s job, exactly as
decryption is 7-Zip's and verification is `sha256sum`'s.


## 7. Rendering and Page Design

### 7.1 PDF writer (in-tree, zero deps)

A hand-written deterministic PDF 1.4 writer: objects in fixed order; vector content only (scaled module
rects, run-merged for 5-10x smaller streams); FlateDecode via stdlib zlib at a pinned level; text via
the base-14 `/Courier` reference (monospace, no embedding - valid forever in PDF 1.4, ASCII-only). NO
`/CreationDate`, `/ModDate`, `/Producer`, `/ID`. Output is byte-identical for the same input, ~10-100
KB/page, and modules land on exact physical sizes at any DPI. Courier is monospace so character width is
exactly `0.6 * pointsize` - all layout math (footer widths, listing columns) is trivial and exact.

### 7.2 Physical defaults (validated)

- **QR version: default 13, CLI-selectable 10..16** (`--qr-version`). The grid scales the symbol up to
  fill the usable page, so higher versions only shrink the module. Restore and the format are
  version-agnostic.
- **Grid and module size.** V13 is laid out 4x6 = 24 codes/page (the per-label blank below each code is
  kept close to the inter-column gap so a sixth row fits); V14/V15 are 4x5 = 20 (their taller symbols
  cannot fit a sixth row above the module floor). The module is COMPUTED to fill the page, so it is
  sensitive to page geometry - the validated sizes are therefore frozen by a regression test
  (`TestModuleSizesFrozen`): **V13 ~0.525 mm (4x6), V15 ~0.510 mm (4x5)**, with **0.51 mm the validated
  floor** that reads cleanly on a real USB 2D barcode scanner. Any layout change that moves a module
  fails that test, forcing a conscious re-validation. The grid uses a tighter top margin than the bottom
  (the QR quiet zone borders the codes) specifically to keep V13 above the floor while leaving room for
  the footer.
- **Validation summary** (synthetic print-scan channel: dot gain, blur sweep crossing the decode
  threshold, skew, noise, JPEG, occlusion; KPI = P(full document restore) under the RS budget):
  - The FORMAT margin (any competent any-era decoder, e.g. zbar) reads 0.5 mm modules with large
    headroom; recovery tiers 2-4 enjoy this margin.
  - The SHIPPED built-in decoder is the weakest reader: it needs ~6 px/module at worst-case subpixel
    phase. Deployment math: 0.5 mm at 300 DPI = 5.9 px (adequate), at 600 DPI = 11.8 px (deep margin).
    The cover recommends scanning at 600 DPI; for marginal scans, `--decoder-cmd 'zbarimg --raw -q'`
    applies the stronger reference margin.
  - **V15 vs V13:** the format margin is identical (the +23.5% density costs the format nothing), but
    the built-in decoder is materially weaker for V15 at worst-case subpixel phase, and at a fixed print
    size V15's modules are ~9% smaller. So **V13 is the default** and **V15 is the documented opt-in**
    (`--qr-version 15`) for workflows committed to 600 DPI scans or zbar-based restore (~24% fewer
    pages).
- **Quiet zone** 4 modules; per-code labels (`D017.120`, and `G<n>` when multi-group); page X/Y and the
  DOCID/recovery footer on every code page.

### 7.3 Sheet composition

1. **COVER SHEET** (the recovery manual; on by default, `--instructions none` to omit): document
   name/SHA-256/length; the geometry as `258 data (K) + 150 parity (M) = N codes ... [GEOM=K.../M...]`;
   the plain-words damage-tolerance budget (per-group K-of-N and the whole-page guarantee); container +
   `KEYFPR` lines when encrypted; restore tiers (the binary; a USB scanner -> text -> `arkrec.c`; a
   camera/QR app -> same; the coreutils one-liner; re-implement from the printed FORMAT spec); a
   standards list (QR ISO/IEC 18004, Base32 RFC 4648, CRC-32 ISO 3309, Reed-Solomon GF(256), SHA-256
   FIPS 180-4, C89, 7z AES-256); and an empty NOTES area.
2. **CODE PAGES** - the interleaved QR grid with per-code labels and the 4-line footer (3.3).
3. **APPENDIX** (`--archive`): a printed FORMAT spec, then **Appendix A** - the `arkrec.c` source set in
   TWO columns at 5pt monospace with a per-line CRC suffix (the source is reflowed to <= 76 columns so
   two columns fit with no wrapping; columns fill completely, so a block may run across a column or page
   break - the line numbers and per-line checks keep retyping unambiguous); and **Appendix B** - the same
   `arkrec.c` gzipped and base64-encoded. Either appendix alone rebuilds the decoder; source-in-text and
   source-in-base64 are mutually bootstrapping.


## 8. Restore Path

- **Inputs:** (a) raster scans PNG/JPEG/TIFF (flatbed or phone); (b) a TEXT FILE of scanned lines (USB
  scanner or any QR app output) - a first-class input, same pipeline after the line parse; (c)
  `--interactive` - read scanned lines LIVE from stdin (a USB HID scanner types one line per QR), with a
  running per-group tally (`G1 6/6  G2 4/7(+3)`), junk/duplicate scans reported and skipped, stopping
  automatically the instant the payload reconstructs so the operator is never asked to scan codes that
  are not needed. Not PDF (document `pdftoppm -r 300`).
- **Decoder:** a built-in union pipeline - a whole-image multi-reader plus per-cell registration (dark-
  density projection profiles) decoded with PURE_BARCODE + TRY_HARDER under both binarizers at native
  resolution - which on real scans recovers strictly more codes than the multi-reader alone. If
  `zbarimg` is installed it is used automatically as a fallback for marginal codes; `--decoder-cmd`
  pipes images to any external decoder and reads back text payloads (the better decoder of 2046 will beat
  anything vendored today, and the format only needs TEXT from it).
- **Pipeline:** collect shards across all inputs (any order, duplicates fine, multiple DOCIDs fine,
  multiple copies of the same document pool together) -> case-fold -> CRC gate -> group by (DOCID, CNT)
  -> RS reconstruct when any K present -> gunzip if flagged -> SHA-256 verify -> write the file. The
  progress report names missing shard indices, and per-code labels on the sheets let the operator
  physically find and rescan exactly those codes.


## 9. The Printed Reference Decoder (`arkrec.c`)

A single C89 file, libc only (`stdio.h stdlib.h string.h`), compiles with any `cc` and no flags. It
contains NO cryptography, NO compression, and NO image processing - but it DOES contain CRC-32, the
corruption detector that decides when parity recovery runs. "Zero crypto" never meant "zero integrity."
It is ~475 lines and is a TESTED build target: `internal/refcheck` compiles it and asserts it produces
identical output to the Go decoder on the same shard sets, including damaged sets.

### 9.1 Processing pipeline

Input: one or more text files (or stdin), one scanned line per QR, any order, duplicates and unrelated
lines allowed - produced by ANY symbol decoder (USB scanner into an editor, `zbarimg`, a phone app).
Output: the recovered blob plus a status report; the blob is then handed to standard external tools.

1. Read lines; case-fold; find the `PA1:` anchor (skips scanner prefixes and junk).
2. Parse the 6 colon fields; malformed/truncated lines are rejected (that shard stays missing).
3. Base32-decode the payload; non-`A-Z2-7` -> reject the line.
4. CRC gate: recompute CRC-32 over the canonical prefix + payload; mismatch -> discard -> a known
   ERASURE at that index. This catches scanner mis-transmission, retyping errors, misdecodes that
   slipped the symbol-level EC, and header mangling.
5. Dedup on (DOCID, GROUP, TYPE, IDX); copies must be byte-identical.
6. Read the metadata shard -> length, container/gzip flags, expected SHA-256 (echoed for the external
   verify step).
7. Per group: all K data shards present -> concatenate (systematic code, no math); else if valid
   shards >= K -> RS erasure decode at the known-missing positions; else report exactly which indices
   are missing and how many more are needed (a first-class partial-progress loop).
8. Write the blob; print the verbatim follow-up commands (`sha256sum` - reminding that its first 8 hex
   must equal the DOCID on the sheets - then `gunzip` and/or `7z x` per the metadata flags).

Exit status: 0 = written; 1 = fatal (no / too few / inconsistent shards - the message names what is
missing); 2 = usage.

### 9.2 The corruption-detection chain

Each layer turns its failure into the next layer's clean input:

| Layer | Detector | Catches | On failure |
|-------|----------|---------|-----------|
| QR symbol | ISO 18004 internal Reed-Solomon (scanner / QR app) | smudges, dots, small tears within a code | repaired transparently, or no decode -> shard missing |
| Shard line | CRC-32 over prefix + payload (arkrec.c and paperark) | mis-transmission, retyping, misdecodes, header mangling | shard discarded -> known erasure |
| Document group | shard accounting (have vs K) | whole lost codes and pages | RS erasure decode if >= K valid; else named missing-index report |
| Whole file | SHA-256 vs cover/footer (external `sha256sum`) | anything that slipped all layers, incl. decoder bugs | user alerted |
| Container | 7z internal CRC + AES integrity (external 7-Zip) | wrong passphrase, residual corruption | 7z refuses/reports |

### 9.3 External components contract

`arkrec.c` may assume ONLY multi-decade, multiply-implemented standards, each replaceable by any
era-equivalent: a QR symbol decoder (ISO/IEC 18004 - piped/typed, never linked); a C89 compiler;
`sha256sum` (FIPS 180-4); `gunzip` (RFC 1952, only if the gzip flag is set); `7z` (only if the document
was encrypted). Explicitly NOT assumed: the paperark binary, Go, any package registry, any network, any
library beyond libc, any specific QR decoder. The cover states this bill of materials in prose.


## 10. Self-Test

`paperark encode` self-tests by default (opt out with `--no-self-test`): it re-decodes the artifact it
just produced and requires it to reconstruct the input before reporting success. Two stages, several
tiers; a "gate" tier fails the encode, an "advisory" tier only warns.

- **Matrix tier** (always; the codes re-rendered to a clean raster): `matrix/embedded` (gate) and
  `matrix/zbar` (gate, if `zbarimg` present) prove the code CONTENT decodes; `matrix/embedded+bash`
  (advisory) reconstructs via the coreutils-only pipeline (3.4), including a run with the metadata shard
  removed.
- **Real-PDF tier** (if `mutool`/`pdftoppm` present; rasterizes the ACTUAL written PDF at 300 DPI):
  `pdf/embedded` (gate) is the authoritative artifact check with our own decoder; `pdf/zbar` (gate) and,
  with a C compiler, `pdf/zbar+arkrec` (advisory - builds the embedded `arkrec.c` and reconstructs from
  zbar's lines, verifying the full tool-independent path).

The gate is strict: it is not enough that the file reconstructs (parity would mask a marginal artifact
on a clean render); at least **95% of the codes must decode** (missed <= 5% of TOTAL codes), so the
redundancy stays nearly intact and real print/scan loss still has margin. NOTE: the built-in decoder is
the authoritative gate; zbar is known to be flaky on low-DPI DIGITAL rasters specifically (it needs more
pixels per module than the built-in there, while being the stronger reader on real scans), so a small
zbar miss at 300 DPI on a tiny document is expected, not an artifact defect.


## 11. Dependencies and Longevity

Vendored Go modules (committed under `vendor/`): a QR encoder, a pure-Go QR decoder (canary-grade, with
the `--decoder-cmd` escape hatch), `klauspost/reedsolomon` (cross-checked against the in-tree RS), and
`golang.org/x/image`/`x/term`. In-tree / stdlib only: the PDF writer; the minimal 7z-AES writer/reader
(`crypto/aes`, `crypto/cipher`, `crypto/sha256`, `crypto/rand`); `compress/gzip`/`zlib`; `hash/crc32`;
BIP-39 and the BIP-32 fingerprint. No `golang.org/x/crypto` (the 7z KDF is iterated SHA-256, stdlib). No
cgo, no PDF library, no network, no registry at runtime.

Toolchain: Go (Go 1 compatibility promise); `vendor/` committed; releases ship a source tarball plus
static binaries. The recovery guarantee rests on standards + the printed spec + the minimal printed
decoder - never on a surviving binary or registry.


## 12. Status

v1.0, release-candidate. The on-paper format (`PA1`) is the freeze candidate. The validated module
sizes are frozen by `TestModuleSizesFrozen`; the Go decoder and `arkrec.c` are kept identical by
`internal/refcheck`; the encode self-test gates every artifact against its own decoder (and zbar +
`arkrec.c` when present). Remaining before a hard format freeze: a real print + flatbed-scan
calibration pass (to confirm or adjust the synthetic-channel module floor on physical media), and a
decision on flipping the default to V15 once that calibration exists.
