package rs

import (
	"bytes"
	"fmt"
	"testing"
)

// fixed 4x8 data shards for the golden vector
func goldenData() [][]byte {
	return [][]byte{
		[]byte("PAPERARK"),
		[]byte("GOLDENRS"),
		[]byte("VECTORS!"),
		[]byte("GF256-OK"),
	}
}

// TestGoldenParity pins the exact RS matrix convention (klauspost default: Vandermonde-derived
// systematic over GF(2^8), polynomial 0x11D). The printed spec and arkrec.c must reproduce these
// bytes. A dependency upgrade that changes them is a FORMAT BREAK - reject it.
func TestGoldenParity(t *testing.T) {
	parity, err := Encode(goldenData(), 2)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	got := fmt.Sprintf("%x %x", parity[0], parity[1])
	want := "84cdedf8afddf94c 87ed82a4c1efb165"
	if got != want {
		t.Fatalf("golden parity:\n got %s\nwant %s", got, want)
	}
}

func TestAnyKofN(t *testing.T) {
	data := goldenData()
	parity, err := Encode(data, 2)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	// all C(6,2)=15 double-erasure patterns must recover
	for a := 0; a < 6; a++ {
		for b := a + 1; b < 6; b++ {
			shards := make([][]byte, 6)
			for i := 0; i < 4; i++ {
				shards[i] = append([]byte(nil), data[i]...)
			}
			for i := 0; i < 2; i++ {
				shards[4+i] = append([]byte(nil), parity[i]...)
			}
			shards[a], shards[b] = nil, nil
			if err := Reconstruct(shards, 4); err != nil {
				t.Fatalf("erase (%d,%d): %v", a, b, err)
			}
			for i := 0; i < 4; i++ {
				if !bytes.Equal(shards[i], data[i]) {
					t.Fatalf("erase (%d,%d): shard %d mismatch: %x", a, b, i, shards[i])
				}
			}
		}
	}
}

func TestTooManyErasures(t *testing.T) {
	data := goldenData()
	parity, _ := Encode(data, 2)
	shards := [][]byte{nil, nil, nil, data[3], parity[0], parity[1]}
	if err := Reconstruct(shards, 4); err == nil {
		t.Fatal("3 erasures with M=2 must fail")
	}
}

func TestGeometryLimits(t *testing.T) {
	if _, err := Encode(make([][]byte, 0), 1); err == nil {
		t.Error("K=0 accepted")
	}
	big := make([][]byte, 200)
	for i := range big {
		big[i] = []byte{1}
	}
	if _, err := Encode(big, 56); err == nil {
		t.Error("K+M=256 accepted, limit is 255")
	}
	if _, err := Encode(big, 55); err != nil {
		t.Errorf("K+M=255 rejected: %v", err)
	}
}
