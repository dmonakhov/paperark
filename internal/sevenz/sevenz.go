// Package sevenz is a bare-bones 7z writer/reader for ONE use case: a single file, stored without
// compression, encrypted with AES-256 (the standard 7zAES coder, codec 06F10701). Archives it
// writes open in stock 7-Zip/p7zip with just the passphrase; it reads back its own output plus
// stock-7z archives created with `-t7z -m0=copy -mhc=off -p...` (uncompressed plain header).
//
// This is deliberately NOT a general 7z implementation (model: ColdCard compat7z). No LZMA, no
// multi-file, no encrypted/compressed headers - anything else is rejected with a clear error.
//
// Format facts pinned here (and printed in the backup's recovery appendix):
//   - KDF: key = SHA-256 over 2^19 iterations of (salt || UTF-16LE(password) || counter_le64).
//   - Cipher: AES-256-CBC, plaintext zero-padded to 16; true length kept in the header.
//   - Writer emits a 16-byte random salt + 16-byte random IV (coder properties D3 FF salt iv).
//   - Integrity: CRC-32 of the plaintext stored as the folder digest.
package sevenz

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
)

var signature = []byte{'7', 'z', 0xBC, 0xAF, 0x27, 0x1C}

const (
	kEnd              = 0x00
	kHeader           = 0x01
	kMainStreamsInfo  = 0x04
	kFilesInfo        = 0x05
	kPackInfo         = 0x06
	kUnPackInfo       = 0x07
	kSubStreamsInfo   = 0x08
	kSize             = 0x09
	kCRC              = 0x0A
	kFolder           = 0x0B
	kCodersUnPackSize = 0x0C
	kNumUnPackStream  = 0x0D
	kEmptyStream      = 0x0E
	kName             = 0x11
	kEncodedHeader    = 0x17

	numCyclesPower = 19
)

var aesCodecID = []byte{0x06, 0xF1, 0x07, 0x01}

// --- primitives ---

func utf16le(s string) []byte {
	b := make([]byte, 0, 2*len(s))
	for i := 0; i < len(s); i++ {
		b = append(b, s[i], 0)
	}
	return b
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// deriveKey implements the 7z AES KDF.
func deriveKey(password string, salt []byte, cyclesPower uint) []byte {
	pass := utf16le(password)
	h := sha256.New()
	var ctr [8]byte
	for i := uint64(0); i < 1<<cyclesPower; i++ {
		binary.LittleEndian.PutUint64(ctr[:], i)
		h.Write(salt)
		h.Write(pass)
		h.Write(ctr[:])
	}
	return h.Sum(nil)
}

// writeNumber emits the 7z variable-length integer: n leading 1-bits in the first byte mean n
// little-endian extra bytes; the remaining low bits of the first byte are the value's HIGH part.
func writeNumber(w *bytes.Buffer, v uint64) {
	var n uint
	for n = 0; n < 8; n++ {
		if v < 1<<(7*(n+1)) {
			break
		}
	}
	if n == 8 {
		w.WriteByte(0xFF)
		var le [8]byte
		binary.LittleEndian.PutUint64(le[:], v)
		w.Write(le[:])
		return
	}
	mask := byte(0)
	if n > 0 {
		mask = byte(0xFF) << (8 - n)
	}
	w.WriteByte(mask | byte(v>>(8*n)))
	for i := uint(0); i < n; i++ {
		w.WriteByte(byte(v >> (8 * i)))
	}
}

func readNumber(r *bytes.Reader) (uint64, error) {
	first, err := r.ReadByte()
	if err != nil {
		return 0, err
	}
	var v uint64
	mask := byte(0x80)
	for n := uint(0); n < 8; n++ {
		if first&mask == 0 {
			return v | uint64(first&(mask-1))<<(8*n), nil
		}
		b, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		v |= uint64(b) << (8 * n)
		mask >>= 1
	}
	return v, nil
}

func readByte(r *bytes.Reader) (byte, error) { return r.ReadByte() }

// --- writer ---

// Encrypt wraps plaintext as a single-file AES-256 7z archive. rnd supplies salt+IV; pass nil for
// crypto/rand (tests inject a fixed reader for deterministic output).
func Encrypt(name string, plain []byte, password string, rnd io.Reader) ([]byte, error) {
	if len(plain) == 0 {
		return nil, fmt.Errorf("sevenz: empty input")
	}
	if !isASCII(name) || !isASCII(password) || name == "" || password == "" {
		return nil, fmt.Errorf("sevenz: name and password must be non-empty printable ASCII")
	}
	if rnd == nil {
		rnd = rand.Reader
	}
	salt := make([]byte, 16)
	iv := make([]byte, 16)
	if _, err := io.ReadFull(rnd, salt); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(rnd, iv); err != nil {
		return nil, err
	}

	key := deriveKey(password, salt, numCyclesPower)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	padded := make([]byte, (len(plain)+15)/16*16)
	copy(padded, plain)
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, padded)

	// coder properties: cycles | salt flag | IV flag, sizes, then salt and IV
	props := append([]byte{numCyclesPower | 0x80 | 0x40, 0xFF}, append(salt, iv...)...)

	var h bytes.Buffer
	h.WriteByte(kHeader)
	h.WriteByte(kMainStreamsInfo)
	h.WriteByte(kPackInfo)
	writeNumber(&h, 0) // PackPos
	writeNumber(&h, 1) // NumPackStreams
	h.WriteByte(kSize)
	writeNumber(&h, uint64(len(ct)))
	h.WriteByte(kEnd)
	h.WriteByte(kUnPackInfo)
	h.WriteByte(kFolder)
	writeNumber(&h, 1) // NumFolders
	h.WriteByte(0)     // not external
	writeNumber(&h, 1) // NumCoders
	h.WriteByte(0x20 | byte(len(aesCodecID)))
	h.Write(aesCodecID)
	writeNumber(&h, uint64(len(props)))
	h.Write(props)
	h.WriteByte(kCodersUnPackSize)
	writeNumber(&h, uint64(len(plain)))
	h.WriteByte(kEnd) // end UnPackInfo
	// plaintext CRC goes in SubStreamsInfo - stock 7-Zip only verifies it there (folder-level
	// CRCs are ignored by `7z t`, verified empirically against 7-Zip 23.01)
	h.WriteByte(kSubStreamsInfo)
	h.WriteByte(kCRC)
	h.WriteByte(1) // all defined
	var crcb [4]byte
	binary.LittleEndian.PutUint32(crcb[:], crc32.ChecksumIEEE(plain))
	h.Write(crcb[:])
	h.WriteByte(kEnd) // end SubStreamsInfo
	h.WriteByte(kEnd) // end MainStreamsInfo
	h.WriteByte(kFilesInfo)
	writeNumber(&h, 1) // NumFiles
	h.WriteByte(kName)
	nameData := append([]byte{0}, append(utf16le(name), 0, 0)...) // external=0, UTF-16LE, NUL
	writeNumber(&h, uint64(len(nameData)))
	h.Write(nameData)
	h.WriteByte(kEnd) // end FilesInfo
	h.WriteByte(kEnd) // end Header

	var out bytes.Buffer
	out.Write(signature)
	out.WriteByte(0)
	out.WriteByte(4) // format version 0.4
	var start [20]byte
	binary.LittleEndian.PutUint64(start[0:], uint64(len(ct)))
	binary.LittleEndian.PutUint64(start[8:], uint64(h.Len()))
	binary.LittleEndian.PutUint32(start[16:], crc32.ChecksumIEEE(h.Bytes()))
	binary.LittleEndian.PutUint32(crcb[:], crc32.ChecksumIEEE(start[:]))
	out.Write(crcb[:])
	out.Write(start[:])
	out.Write(ct)
	out.Write(h.Bytes())
	return out.Bytes(), nil
}

// --- reader ---

type folder struct {
	cycles     uint
	salt, iv   []byte
	unpackSize uint64
	crc        uint32
	hasCRC     bool
}

// Decrypt opens an archive written by Encrypt, or by stock 7-Zip with copy+AES and a plain
// uncompressed header. Returns the stored name and plaintext.
func Decrypt(archive []byte, password string) (string, []byte, error) {
	if len(archive) < 32 || !bytes.Equal(archive[:6], signature) {
		return "", nil, fmt.Errorf("sevenz: not a 7z archive")
	}
	if crc32.ChecksumIEEE(archive[12:32]) != binary.LittleEndian.Uint32(archive[8:12]) {
		return "", nil, fmt.Errorf("sevenz: start header CRC mismatch")
	}
	hdrOff := binary.LittleEndian.Uint64(archive[12:20])
	hdrSize := binary.LittleEndian.Uint64(archive[20:28])
	hdrCRC := binary.LittleEndian.Uint32(archive[28:32])
	if 32+hdrOff+hdrSize > uint64(len(archive)) {
		return "", nil, fmt.Errorf("sevenz: truncated archive")
	}
	hdr := archive[32+hdrOff : 32+hdrOff+hdrSize]
	if crc32.ChecksumIEEE(hdr) != hdrCRC {
		return "", nil, fmt.Errorf("sevenz: header CRC mismatch")
	}

	r := bytes.NewReader(hdr)
	id, err := readByte(r)
	if err != nil {
		return "", nil, err
	}
	if id == kEncodedHeader {
		return "", nil, fmt.Errorf("sevenz: compressed/encrypted header not supported - " +
			"recreate the archive with `7z a -t7z -m0=copy -mhc=off -p...` or with paperark")
	}
	if id != kHeader {
		return "", nil, fmt.Errorf("sevenz: unexpected header id 0x%02x", id)
	}

	var f folder
	var packPos, packSize uint64
	name := ""
	for {
		id, err := readByte(r)
		if err != nil {
			return "", nil, err
		}
		if id == kEnd {
			break
		}
		switch id {
		case kMainStreamsInfo:
			if packPos, packSize, err = parseStreams(r, &f); err != nil {
				return "", nil, err
			}
		case kFilesInfo:
			if name, err = parseFiles(r); err != nil {
				return "", nil, err
			}
		default:
			return "", nil, fmt.Errorf("sevenz: unsupported header section 0x%02x", id)
		}
	}
	if f.unpackSize == 0 || packSize == 0 {
		return "", nil, fmt.Errorf("sevenz: no stream info found")
	}
	if 32+packPos+packSize > uint64(len(archive)) {
		return "", nil, fmt.Errorf("sevenz: packed stream out of range")
	}
	ct := archive[32+packPos : 32+packPos+packSize]
	if len(ct)%16 != 0 {
		return "", nil, fmt.Errorf("sevenz: ciphertext length %d not block-aligned", len(ct))
	}
	if f.unpackSize > packSize {
		return "", nil, fmt.Errorf("sevenz: unpack size %d exceeds packed size %d", f.unpackSize, packSize)
	}

	key := deriveKey(password, f.salt, f.cycles)
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", nil, err
	}
	plain := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, f.iv).CryptBlocks(plain, ct)
	plain = plain[:f.unpackSize]
	if f.hasCRC && crc32.ChecksumIEEE(plain) != f.crc {
		return "", nil, fmt.Errorf("sevenz: CRC mismatch - wrong passphrase or corrupted archive")
	}
	return name, plain, nil
}

func parseStreams(r *bytes.Reader, f *folder) (packPos, packSize uint64, err error) {
	for {
		id, err := readByte(r)
		if err != nil {
			return 0, 0, err
		}
		switch id {
		case kEnd:
			return packPos, packSize, nil
		case kPackInfo:
			if packPos, packSize, err = parsePackInfo(r); err != nil {
				return 0, 0, err
			}
		case kUnPackInfo:
			if err = parseUnpackInfo(r, f); err != nil {
				return 0, 0, err
			}
		case kSubStreamsInfo:
			if err = parseSubStreams(r, f); err != nil {
				return 0, 0, err
			}
		default:
			return 0, 0, fmt.Errorf("sevenz: unsupported streams section 0x%02x", id)
		}
	}
}

func parsePackInfo(r *bytes.Reader) (pos, size uint64, err error) {
	if pos, err = readNumber(r); err != nil {
		return
	}
	n, err := readNumber(r)
	if err != nil {
		return 0, 0, err
	}
	if n != 1 {
		return 0, 0, fmt.Errorf("sevenz: %d pack streams, want 1", n)
	}
	for {
		id, err := readByte(r)
		if err != nil {
			return 0, 0, err
		}
		switch id {
		case kEnd:
			return pos, size, nil
		case kSize:
			if size, err = readNumber(r); err != nil {
				return 0, 0, err
			}
		default:
			return 0, 0, fmt.Errorf("sevenz: unsupported pack info field 0x%02x", id)
		}
	}
}

func parseUnpackInfo(r *bytes.Reader, f *folder) error {
	id, err := readByte(r)
	if err != nil {
		return err
	}
	if id != kFolder {
		return fmt.Errorf("sevenz: want kFolder, got 0x%02x", id)
	}
	if n, err := readNumber(r); err != nil || n != 1 {
		return fmt.Errorf("sevenz: %d folders, want 1 (err %v)", n, err)
	}
	if ext, err := readByte(r); err != nil || ext != 0 {
		return fmt.Errorf("sevenz: external folder data not supported")
	}
	nc, err := readNumber(r)
	if err != nil || nc < 1 || nc > 2 {
		return fmt.Errorf("sevenz: %d coders, want 1 or 2 (only copy+AES supported; err %v)", nc, err)
	}
	numCoders := int(nc)
	sawAES := false
	for i := 0; i < numCoders; i++ {
		flags, err := readByte(r)
		if err != nil {
			return err
		}
		idLen := int(flags & 0x0F)
		if flags&0x10 != 0 {
			return fmt.Errorf("sevenz: complex coders not supported")
		}
		codec := make([]byte, idLen)
		if _, err := io.ReadFull(r, codec); err != nil {
			return err
		}
		isAES := bytes.Equal(codec, aesCodecID)
		isCopy := len(codec) == 1 && codec[0] == 0x00
		if !isAES && !isCopy {
			return fmt.Errorf("sevenz: codec %x not supported (need 7zAES or Copy; was the archive "+
				"compressed? use -m0=copy)", codec)
		}
		var props []byte
		if flags&0x20 != 0 {
			plen, err := readNumber(r)
			if err != nil {
				return err
			}
			props = make([]byte, plen)
			if _, err := io.ReadFull(r, props); err != nil {
				return err
			}
		}
		if isAES {
			sawAES = true
			if err := parseAESProps(props, f); err != nil {
				return err
			}
		}
	}
	if !sawAES {
		return fmt.Errorf("sevenz: archive is not encrypted (no 7zAES coder)")
	}
	// simple 1-in/1-out coders: numBindPairs = totalOutStreams - 1; the single packed stream
	// index is implicit. Track bound out-streams to find the folder's final output.
	boundOut := map[uint64]bool{}
	for i := 0; i < numCoders-1; i++ {
		if _, err := readNumber(r); err != nil { // in-index
			return err
		}
		out, err := readNumber(r)
		if err != nil {
			return err
		}
		boundOut[out] = true
	}
	for {
		id, err := readByte(r)
		if err != nil {
			return err
		}
		switch id {
		case kEnd:
			return nil
		case kCodersUnPackSize:
			for i := 0; i < numCoders; i++ {
				sz, err := readNumber(r)
				if err != nil {
					return err
				}
				if !boundOut[uint64(i)] {
					f.unpackSize = sz // the unbound out-stream is the folder output
				}
			}
		case kCRC:
			all, err := readByte(r)
			if err != nil {
				return err
			}
			if all != 1 {
				return fmt.Errorf("sevenz: partial CRC vectors not supported")
			}
			var b [4]byte
			if _, err := io.ReadFull(r, b[:]); err != nil {
				return err
			}
			f.crc = binary.LittleEndian.Uint32(b[:])
			f.hasCRC = true
		default:
			return fmt.Errorf("sevenz: unsupported unpack info field 0x%02x", id)
		}
	}
}

func parseAESProps(props []byte, f *folder) error {
	if len(props) < 1 {
		return fmt.Errorf("sevenz: empty AES properties")
	}
	b0 := props[0]
	f.cycles = uint(b0 & 0x3F)
	if f.cycles > 24 {
		return fmt.Errorf("sevenz: KDF cycles power %d unreasonably large", f.cycles)
	}
	saltSize, ivSize := 0, 0
	at := 1
	if b0&0xC0 != 0 {
		if len(props) < 2 {
			return fmt.Errorf("sevenz: truncated AES properties")
		}
		b1 := props[1]
		at = 2
		if b0&0x80 != 0 {
			saltSize = int(b1>>4) + 1
		}
		if b0&0x40 != 0 {
			ivSize = int(b1&0x0F) + 1
		}
	}
	if len(props) != at+saltSize+ivSize {
		return fmt.Errorf("sevenz: AES properties length %d, want %d", len(props), at+saltSize+ivSize)
	}
	f.salt = append([]byte(nil), props[at:at+saltSize]...)
	iv := make([]byte, 16) // zero-padded to the AES block size
	copy(iv, props[at+saltSize:])
	f.iv = iv
	return nil
}

// parseSubStreams handles the optional section for the single-folder single-stream case.
func parseSubStreams(r *bytes.Reader, f *folder) error {
	for {
		id, err := readByte(r)
		if err != nil {
			return err
		}
		switch id {
		case kEnd:
			return nil
		case kNumUnPackStream:
			if n, err := readNumber(r); err != nil || n != 1 {
				return fmt.Errorf("sevenz: %d substreams, want 1 (err %v)", n, err)
			}
		case kCRC:
			// digests for streams whose folder has no CRC; with one substream and a folder CRC
			// already defined there is nothing to read except the AllDefined byte
			all, err := readByte(r)
			if err != nil {
				return err
			}
			if !f.hasCRC {
				if all != 1 {
					return fmt.Errorf("sevenz: partial substream CRCs not supported")
				}
				var b [4]byte
				if _, err := io.ReadFull(r, b[:]); err != nil {
					return err
				}
				f.crc = binary.LittleEndian.Uint32(b[:])
				f.hasCRC = true
			}
		default:
			return fmt.Errorf("sevenz: unsupported substreams field 0x%02x", id)
		}
	}
}

func parseFiles(r *bytes.Reader) (string, error) {
	if n, err := readNumber(r); err != nil || n != 1 {
		return "", fmt.Errorf("sevenz: %d files, want exactly 1 (err %v)", n, err)
	}
	name := ""
	for {
		id, err := readByte(r)
		if err != nil {
			return "", err
		}
		if id == kEnd {
			return name, nil
		}
		size, err := readNumber(r)
		if err != nil {
			return "", err
		}
		data := make([]byte, size)
		if _, err := io.ReadFull(r, data); err != nil {
			return "", err
		}
		switch id {
		case kName:
			if len(data) < 3 || data[0] != 0 {
				return "", fmt.Errorf("sevenz: external names not supported")
			}
			u := data[1:]
			for i := 0; i+1 < len(u); i += 2 {
				if u[i] == 0 && u[i+1] == 0 {
					u = u[:i]
					break
				}
				if u[i+1] != 0 {
					return "", fmt.Errorf("sevenz: non-ASCII file name not supported")
				}
			}
			b := make([]byte, 0, len(u)/2)
			for i := 0; i < len(u); i += 2 {
				b = append(b, u[i])
			}
			name = string(b)
		case kEmptyStream:
			return "", fmt.Errorf("sevenz: empty files not supported")
		default:
			// kMTime, kWinAttributes, kDummy padding etc: skip
		}
	}
}
