// Package paperark exposes repository-level embedded assets.
package paperark

import _ "embed"

// ArkrecSource is the printed C89 reference decoder, embedded so the binary can compose the
// backup's appendix (checksummed source listing + the same file as QR codes) without needing the
// repository present at run time.
//
//go:embed ref/arkrec.c
var ArkrecSource []byte
