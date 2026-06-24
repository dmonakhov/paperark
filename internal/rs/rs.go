// Package rs provides the cross-shard erasure layer: systematic Reed-Solomon over GF(256),
// "any K of N" recovery. One shard = one QR payload; N = K data + M parity, N <= 255.
//
// The matrix construction is pinned by golden vectors in rs_test.go: the printed format spec and the
// arkrec.c reference decoder must reproduce these exact parity bytes. If a dependency upgrade ever
// changes them, that is a format break and must be rejected.
package rs

import (
	"fmt"

	"github.com/klauspost/reedsolomon"
)

const MaxShards = 255 // GF(2^8) systematic limit for one group

func codec(k, m int) (reedsolomon.Encoder, error) {
	if k < 1 || m < 0 || k+m > MaxShards {
		return nil, fmt.Errorf("rs: bad geometry K=%d M=%d (max %d total)", k, m, MaxShards)
	}
	return reedsolomon.New(k, m)
}

// Encode returns M parity shards for the given K equal-length data shards (which are not modified).
func Encode(data [][]byte, m int) ([][]byte, error) {
	enc, err := codec(len(data), m)
	if err != nil {
		return nil, err
	}
	size := len(data[0])
	all := make([][]byte, len(data)+m)
	copy(all, data)
	for i := len(data); i < len(all); i++ {
		all[i] = make([]byte, size)
	}
	if err := enc.Encode(all); err != nil {
		return nil, fmt.Errorf("rs: encode: %w", err)
	}
	return all[len(data):], nil
}

// Reconstruct fills in missing (nil) shards in place. shards has length K+M, in document order:
// data shards first, then parity. Any K non-nil shards suffice.
func Reconstruct(shards [][]byte, k int) error {
	enc, err := codec(k, len(shards)-k)
	if err != nil {
		return err
	}
	if err := enc.Reconstruct(shards); err != nil {
		return fmt.Errorf("rs: reconstruct: %w", err)
	}
	ok, err := enc.Verify(shards)
	if err != nil {
		return fmt.Errorf("rs: verify: %w", err)
	}
	if !ok {
		return fmt.Errorf("rs: verify failed after reconstruct")
	}
	return nil
}
