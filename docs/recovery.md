# Restoring a paperark backup

This is the long-form companion to the "How to use" section of the [README](../README.md). It walks
through every way to read a backup back, from the easiest (the `paperark` binary) down to the one that
needs nothing but a QR reader and a POSIX shell. **None of the paths past the first require paperark to
still exist** - that is the whole point of the format.

Each printed page is self-describing: the cover sheet is a full recovery manual, and every code page
carries a footer "recovery kit" with the exact restore command, this document's DOCID and length, the
file's SHA-256, and where to fetch the sources. So a single surviving page tells you how to proceed.


## Recovery tiers

The tiers go from most convenient to most durable. Higher tiers need less software and recover from
worse damage; you only drop to a lower tier if the one above is unavailable.

1. **paperark binary.** `paperark restore -o FILE scans/*.png`. The built-in decoder is reliable from
   ~300 DPI; if a scan is marginal and `zbarimg` is installed, paperark uses it automatically as a
   fallback. Recovers from lost/damaged codes via Reed-Solomon parity.
2. **USB barcode scanner or webcam -> text file -> paperark.** Any cheap 2D scanner or QR app turns the
   pages into one text line per code; feed that to `paperark restore --lines` or `--interactive`. Still
   uses parity.
3. **Text file -> the printed C reference decoder (`arkrec.c`).** When paperark itself is gone, build the
   ~400-line C89 decoder printed in the appendix with any C compiler and run it on the scanned lines. Also
   uses parity, so it recovers from lost pages.
4. **Text file -> coreutils only.** No paperark, no compiler: a plain `sort | grep | base32 -d` pipeline,
   printed verbatim in every page footer. Has **no** Reed-Solomon, so it needs every data code present.
5. **The printed format specification.** The cover sheet's FORMAT section is a complete spec; reimplement
   the decoder from scratch if all else fails.

Scan at 300 DPI or higher for the built-in decoder. Below that, install zbar (`zbarimg`) - paperark picks
it up automatically - or pass `--decoder-cmd "zbarimg --raw -q"`.


## Tier 1-2: restore with paperark

### From scanned images

Scan or photograph every code page, then:

```sh
paperark restore -o sample1.txt scans/*.png
```

Image arguments (PNG/JPEG/TIFF) decode with the built-in QR reader. If that decode comes up short and
`zbarimg` is installed, paperark retries with zbar automatically (the built-in decoder needs ~300 DPI;
zbar reads lower-DPI scans). You can also force an external decoder with
`--decoder-cmd "zbarimg --raw -q"`.

### From pre-scanned text lines

If you already have the codes as text (a USB scanner, a phone QR app, `zbarimg` run by hand), put one
code per line in a file and pass it with `--lines`; it may be mixed with image arguments:

```sh
zbarimg --raw -q scans/*.png | grep '^PA1:' > qrs.txt
paperark restore --lines qrs.txt -o sample1.txt
```

### Interactive, with a USB HID scanner

A cheap USB 2D barcode scanner is an excellent option, especially for a headless host or a Raspberry Pi.
It enumerates as a USB keyboard and "types" each decoded code, followed by Enter, so there is nothing to
calibrate. `paperark restore --interactive` reads that stream live off stdin, one code at a time:

```sh
paperark restore --interactive -o sample1.txt        # add --decrypt for an encrypted backup
```

Each accepted code updates a running per-group tally - `G1 6/6  G2 4/7(+3)` (have/need, `+n` still
missing, `?` until a data code reveals the group size). Junk scans show `[skip]`, duplicates show
`[dup]`; order does not matter. paperark attempts a real reassembly after every code and **stops the
instant enough are in** - you are never asked to scan codes you do not need. Ctrl-D finishes early; an
incomplete set then names the exact missing shards.

Notes:

- The scanner must append Enter/CR after each scan. This is the default on most units; otherwise enable
  its CR/LF suffix using the setup barcode in the scanner's manual.
- Red-laser units usually cannot read a screen - print the pages, or use a phone-camera QR app and paste
  the lines into a file, then `paperark restore --lines lines.txt -o sample1.txt`.


## Tier 4: recover with coreutils only (no paperark, no compiler)

If all you have is a QR reader and a shell, you can still get the file back. The payload is plain Base32
in the `PA1:` lines (every payload is a whole number of 8-char groups, so stock `base32 -d` decodes it),
and GRP/IDX are zero-padded so a plain `sort` puts the data shards in file order. File content is exactly
the `:D` shards; the metadata is a separate type (`:M`), so nothing needs skipping.

The values you need - the DOCID (`DOC`) and length (`LEN`) - are printed on the META line of every page
footer, and the exact command below is printed there too, with this document's DOCID and LEN already
baked in. So this works even if the cover sheet and the metadata code are both lost.

This path has **no** Reed-Solomon, so it needs every data code present (no lost pages). For damaged scans
use the binary or `arkrec.c`, which do recover from parity.

```sh
# 1. read every code into a text file (any QR reader; zbar shown). One PA1:... record per line.
zbarimg --raw -q scans/*.png > qrs.txt

# list the document(s) by DOCID and how many codes you have
cut -d: -f2 qrs.txt | sort | uniq -c

# DOC and LEN come from the META line in the footer of every page
DOC=C62FB2A4 ; LEN=3000

# 2. reconstruct: the :D shards (file content) in file order, Base32-decoded:
sort -u qrs.txt | grep -E "^PA1:$DOC:G[0-9.]+:D" | cut -d: -f6 | base32 -d | head -c $LEN > recovered

# 3. verify; decrypt if the footer names a container:
sha256sum recovered      # first 8 hex must equal DOC
# 7z x recovered         # only if the footer says 7z-aes256
```

The metadata shard (type `:M`) carries the same facts plus the full SHA-256 and original name, should you
want them and it was scanned:

```sh
sort -u qrs.txt | grep -E "^PA1:$DOC:G[0-9.]+:M" | head -1 | cut -d: -f6 | base32 -d
#   PAPERARK 1 / NAME sample1.txt / LEN 3000 / SHA256 <hex> / GEOM K=17 M=31 [/ CONTAINER 7z-aes256]
```

`paperark encode` self-tests this exact pipeline before reporting success (the `matrix/embedded+bash`
line in its output), including a run with the metadata shard removed, so the procedure is verified
against your build every time you make a backup.


## Encrypted backups

If the footer's META line names a container (`7z-aes256`), the recovered bytes are a standard 7-Zip AES
archive, not the plaintext. Decrypt in one step:

```sh
paperark restore --decrypt -o sample1.txt scans/*.png
```

or recover the archive with any tier above and open it with stock 7-Zip:

```sh
7z x recovered
```

If the backup was printed with `--add-fpr`, the cover sheet and metadata carry a `KEYFPR` (a BIP-32
master fingerprint). Type your passphrase into a hardware signer first and confirm the fingerprint it
shows matches `KEYFPR` before trusting the passphrase - this catches a mistyped or wrong passphrase
before you rely on it.
