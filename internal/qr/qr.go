// Package qr encodes shard lines into QR module matrices. Shard lines use only characters from the
// QR ALPHANUMERIC charset (shard package guarantees this), so symbols encode in alphanumeric mode -
// 5.5 bits/char instead of byte mode's 8 - which the capacity table below assumes and the tests
// enforce by encoding at exact capacity with a forced version.
package qr

import (
	"fmt"

	qrcode "github.com/skip2/go-qrcode"
)

type EC int

const (
	L EC = iota // ~7%
	M           // ~15%
	Q           // ~25% - paperark default for printed media
	H           // ~30%
)

var levels = [...]qrcode.RecoveryLevel{qrcode.Low, qrcode.Medium, qrcode.High, qrcode.Highest}

// alnumCapacity[version-1][level] = max alphanumeric characters (ISO/IEC 18004 table 7),
// versions 1..20: paperark caps symbols far below 20 (small codes survive folds), so the
// table stops where the design space ends.
var alnumCapacity = [20][4]int{
	{25, 20, 16, 10}, {47, 38, 29, 20}, {77, 61, 47, 35}, {114, 90, 67, 50},
	{154, 122, 87, 64}, {195, 154, 108, 84}, {224, 178, 125, 93}, {279, 221, 157, 122},
	{335, 262, 189, 143}, {395, 311, 221, 174}, {468, 366, 259, 200}, {535, 419, 296, 227},
	{619, 483, 352, 259}, {667, 528, 376, 283}, {758, 600, 426, 321}, {854, 656, 470, 365},
	{938, 734, 531, 408}, {1046, 816, 574, 452}, {1153, 909, 644, 493}, {1249, 970, 702, 557},
}

// Capacity returns the maximum number of alphanumeric characters for a symbol version and EC level.
func Capacity(version int, level EC) (int, error) {
	if version < 1 || version > len(alnumCapacity) {
		return 0, fmt.Errorf("qr: version %d out of range 1..%d", version, len(alnumCapacity))
	}
	if level < L || level > H {
		return 0, fmt.Errorf("qr: bad EC level %d", level)
	}
	return alnumCapacity[version-1][level], nil
}

// Size returns the module count per side for a version (no quiet zone).
func Size(version int) int { return 17 + 4*version }

// Encode renders line at the forced version and EC level, returning the module matrix WITHOUT a
// quiet zone (the layout layer owns placement margins). modules[row][col], row 0 on top.
func Encode(line string, version int, level EC) ([][]bool, error) {
	max, err := Capacity(version, level)
	if err != nil {
		return nil, err
	}
	if len(line) > max {
		return nil, fmt.Errorf("qr: line length %d exceeds V%d-%c capacity %d", len(line), version, "LMQH"[level], max)
	}
	c, err := qrcode.NewWithForcedVersion(line, version, levels[level])
	if err != nil {
		return nil, fmt.Errorf("qr: encode: %w", err)
	}
	c.DisableBorder = true
	m := c.Bitmap()
	if n := Size(version); len(m) != n || len(m[0]) != n {
		return nil, fmt.Errorf("qr: unexpected matrix %dx%d for V%d (want %d)", len(m), len(m[0]), version, n)
	}
	return m, nil
}
