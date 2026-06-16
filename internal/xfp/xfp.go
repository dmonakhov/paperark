// Package xfp computes the BIP-32 master key fingerprint (KEYFPR/XFP) of a BIP-39 mnemonic - the
// 8-hex token every hardware signer displays on seed load, used on the cover sheet to verify
// passphrase possession without disclosure.
//
// Pipeline: mnemonic -> PBKDF2-HMAC-SHA512 (BIP-39 seed) -> HMAC-SHA512("Bitcoin seed") master key
// -> compressed secp256k1 pubkey -> first 4 bytes of RIPEMD160(SHA256(pubkey)).
//
// secp256k1 here is a ~60-line affine double-and-add over math/big: NOT constant-time, which is
// acceptable because it runs on the host that already holds the plaintext passphrase, never on
// secrets an attacker could probe remotely. Locked by the official BIP-32 test vectors.
package xfp

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"math/big"
	"strings"

	"github.com/dmonakhov/paperark/internal/bip39"
)

var (
	pCurve, _ = new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16)
	nCurve, _ = new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
	gx, _     = new(big.Int).SetString("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798", 16)
	gy, _     = new(big.Int).SetString("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8", 16)
)

type point struct{ x, y *big.Int } // nil x = point at infinity

func add(a, b *point) *point {
	if a.x == nil {
		return b
	}
	if b.x == nil {
		return a
	}
	var lam big.Int
	if a.x.Cmp(b.x) == 0 {
		if a.y.Cmp(b.y) != 0 {
			return &point{} // P + (-P)
		}
		// lambda = 3x^2 / 2y
		num := new(big.Int).Mul(a.x, a.x)
		num.Mul(num, big.NewInt(3))
		den := new(big.Int).Lsh(a.y, 1)
		lam.Mul(num, den.ModInverse(den, pCurve))
	} else {
		num := new(big.Int).Sub(b.y, a.y)
		den := new(big.Int).Sub(b.x, a.x)
		den.Mod(den, pCurve)
		lam.Mul(num, den.ModInverse(den, pCurve))
	}
	lam.Mod(&lam, pCurve)
	x := new(big.Int).Mul(&lam, &lam)
	x.Sub(x, a.x)
	x.Sub(x, b.x)
	x.Mod(x, pCurve)
	y := new(big.Int).Sub(a.x, x)
	y.Mul(y, &lam)
	y.Sub(y, a.y)
	y.Mod(y, pCurve)
	return &point{x, y}
}

func scalarBaseMult(k *big.Int) *point {
	r := &point{}
	q := &point{gx, gy}
	for i := k.BitLen() - 1; i >= 0; i-- {
		r = add(r, r)
		if k.Bit(i) == 1 {
			r = add(r, q)
		}
	}
	return r
}

func compress(p *point) []byte {
	out := make([]byte, 33)
	if p.y.Bit(0) == 0 {
		out[0] = 0x02
	} else {
		out[0] = 0x03
	}
	p.x.FillBytes(out[1:])
	return out
}

// pbkdf2-HMAC-SHA512, 2048 iterations, single 64-byte block - the BIP-39 seed derivation.
func bip39Seed(mnemonic, passphrase string) []byte {
	salt := append([]byte("mnemonic"+passphrase), 0, 0, 0, 1)
	mac := hmac.New(sha512.New, []byte(mnemonic))
	mac.Write(salt)
	u := mac.Sum(nil)
	out := append([]byte(nil), u...)
	for i := 1; i < 2048; i++ {
		mac = hmac.New(sha512.New, []byte(mnemonic))
		mac.Write(u)
		u = mac.Sum(nil)
		for j := range out {
			out[j] ^= u[j]
		}
	}
	return out
}

// FromSeed returns the XFP of a BIP-32 seed (any length): fingerprint of the master key m.
func FromSeed(seed []byte) (string, error) {
	mac := hmac.New(sha512.New, []byte("Bitcoin seed"))
	mac.Write(seed)
	i := mac.Sum(nil)
	k := new(big.Int).SetBytes(i[:32])
	if k.Sign() == 0 || k.Cmp(nCurve) >= 0 {
		return "", fmt.Errorf("xfp: invalid master key (astronomically unlikely)")
	}
	pub := compress(scalarBaseMult(k))
	s := sha256.Sum256(pub)
	h160 := ripemd160(s[:])
	return strings.ToUpper(fmt.Sprintf("%x", h160[:4])), nil
}

// FromMnemonic returns the XFP for a BIP-39 mnemonic with an empty BIP-39 passphrase (the
// convention used by the cover sheet; signers show the same value on plain seed load).
//
// It does NOT normalize the input. The mnemonic doubles as the encryption passphrase, so its EXACT
// bytes must be the ones the BIP-39 seed is derived from - otherwise the printed KEYFPR would describe
// a different string than the one that actually encrypts the archive. Non-canonical input (case or
// whitespace) is rejected via bip39.Validate, which also confirms the checksum; the seed is then
// derived from the verbatim mnemonic.
func FromMnemonic(mnemonic string) (string, error) {
	if _, err := bip39.Validate(mnemonic); err != nil {
		return "", err
	}
	return FromSeed(bip39Seed(mnemonic, ""))
}
