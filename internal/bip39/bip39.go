// Package bip39 implements BIP-39 mnemonic generation and checksum validation - stdlib SHA-256 +
// the embedded public-domain English wordlist only, no elliptic-curve code anywhere (KEYFPR/XFP
// display is the hardware signer's job, by design).
package bip39

import (
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"fmt"
	"strings"
)

//go:embed english.txt
var wordlistRaw string

var (
	words     []string       // 2048 words, 11 bits each
	wordIndex map[string]int // word -> index
)

func init() {
	words = strings.Fields(wordlistRaw)
	if len(words) != 2048 {
		panic(fmt.Sprintf("bip39: embedded wordlist has %d words, want 2048", len(words)))
	}
	wordIndex = make(map[string]int, len(words))
	for i, w := range words {
		wordIndex[w] = i
	}
}

// FromEntropy maps entropy (16/20/24/28/32 bytes) to its mnemonic: ENT bits || first ENT/32
// checksum bits of SHA-256(entropy), split into 11-bit word indices.
func FromEntropy(ent []byte) (string, error) {
	if len(ent)%4 != 0 || len(ent) < 16 || len(ent) > 32 {
		return "", fmt.Errorf("bip39: entropy length %d, want 16/20/24/28/32 bytes", len(ent))
	}
	csBits := len(ent) / 4 // ENT/32 bits
	sum := sha256.Sum256(ent)
	bits := append(append([]byte(nil), ent...), sum[0])
	numWords := (len(ent)*8 + csBits) / 11

	out := make([]string, numWords)
	for i := 0; i < numWords; i++ {
		out[i] = words[bitChunk(bits, i)]
	}
	return strings.Join(out, " "), nil
}

// bitChunk extracts the i-th 11-bit group from a byte slice (big-endian bit order).
func bitChunk(b []byte, i int) int {
	v := 0
	for bit := 11 * i; bit < 11*(i+1); bit++ {
		v <<= 1
		if b[bit/8]&(0x80>>(bit%8)) != 0 {
			v |= 1
		}
	}
	return v
}

// Generate returns a fresh checksum-valid mnemonic of numWords (12..24, multiple of 3). Entropy
// comes directly from crypto/rand - no injectable source, so a reviewer sees at a glance that the
// only possible entropy origin is the OS CSPRNG (the age GenerateX25519Identity pattern).
// Deterministic test vectors go through FromEntropy instead.
func Generate(numWords int) (string, error) {
	if numWords%3 != 0 || numWords < 12 || numWords > 24 {
		return "", fmt.Errorf("bip39: word count %d, want 12/15/18/21/24", numWords)
	}
	ent := make([]byte, numWords*4/3)
	if _, err := rand.Read(ent); err != nil {
		return "", err
	}
	return FromEntropy(ent)
}

// Validate checks that mnemonic is a CANONICAL BIP-39 mnemonic - lowercase words from the list,
// separated by single ASCII spaces with no leading, trailing, tab or repeated whitespace - with the
// right word count and a correct checksum. It does NOT normalize: non-canonical input is REJECTED.
//
// This matters because the mnemonic doubles as the encryption passphrase: the EXACT bytes are fed to
// the 7z KDF. If Validate silently folded case/whitespace, the KEYFPR (and any hardware signer) would
// be computed from the canonical form while a different raw string encrypted the archive - so a
// recoverer trusting the printed KEYFPR could type the canonical phrase and fail to decrypt. Rejecting
// forces the passphrase to already be canonical, so fingerprint == encryption key == what stock 7-Zip
// (which performs no normalization) decrypts with.
func Validate(mnemonic string) (int, error) {
	if mnemonic != strings.Join(strings.Fields(mnemonic), " ") {
		return 0, fmt.Errorf("bip39: non-canonical whitespace - use single spaces between words, " +
			"no leading, trailing, tab or repeated spaces")
	}
	if mnemonic != strings.ToLower(mnemonic) {
		return 0, fmt.Errorf("bip39: non-canonical case - BIP-39 words are lowercase")
	}
	ws := strings.Split(mnemonic, " ")
	n := len(ws)
	if n%3 != 0 || n < 12 || n > 24 {
		return n, fmt.Errorf("bip39: %d words, want 12/15/18/21/24", n)
	}
	totalBits := n * 11
	csBits := totalBits / 33
	entBytes := (totalBits - csBits) / 8

	bits := make([]byte, (totalBits+7)/8)
	for i, w := range ws {
		idx, ok := wordIndex[w]
		if !ok {
			return n, fmt.Errorf("bip39: word %d (%q) is not in the BIP-39 list", i+1, w)
		}
		for bit := 0; bit < 11; bit++ {
			if idx&(1<<(10-bit)) != 0 {
				pos := 11*i + bit
				bits[pos/8] |= 0x80 >> (pos % 8)
			}
		}
	}
	ent := bits[:entBytes]
	sum := sha256.Sum256(ent)
	mask := byte(0xFF) << (8 - csBits)
	if bits[entBytes]&mask != sum[0]&mask {
		return n, fmt.Errorf("bip39: checksum mismatch - a word is wrong, missing, or out of order")
	}
	return n, nil
}
