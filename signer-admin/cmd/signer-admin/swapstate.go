package main

import (
	"fmt"
	"os"
)

// splitSwapEncrypted says whether the OS encrypts its swap, on an OS whose
// swap cannot be turned off (macOS, osSwapEncrypted). It is nil where
// checkSwap covers swap (Linux). Tests replace it.
var splitSwapEncrypted = osSwapEncrypted

// checkSwapEncrypted refuses to go on when read says the swap is not
// encrypted, or cannot tell: the heap and the RAM disk's pages, and the
// secrets in them, can then reach a disk in the clear. With allow
// (-allow-swap) it warns on stderr and goes on. With a nil read it checks
// nothing. It has no build tag, so the tests run on every OS.
func checkSwapEncrypted(read func() (bool, error), allow bool) error {
	if read == nil {
		return nil
	}
	var why string
	switch enc, err := read(); {
	case err != nil:
		why = fmt.Sprintf("cannot tell whether swap is encrypted (%v), so secrets may reach a disk in the clear", err)
	case !enc:
		why = "swap is not encrypted, so secrets can reach a disk in the clear"
	default:
		return nil
	}
	if allow {
		fmt.Fprintf(os.Stderr, "signer-admin split: warning: %s\n", why)
		return nil
	}
	return fmt.Errorf("%s; pass -allow-swap to go on with a warning", why)
}
