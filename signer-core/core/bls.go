package core

/*
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "signer_core.h"

*/
import "C"

import (
	"fmt"
	"unsafe"

	"github.com/lidofinance/tee-signer/signer-protocol"
)

// Verify checks a BLS signature with blst (sc_bls_verify, Ethereum POP
// ciphersuite) over a 32-byte signing root.
func Verify(pubkey backend.Pubkey, signingRoot backend.Root, sig backend.Signature) bool {
	return C.sc_bls_verify(u8(pubkey[:]), u8(signingRoot[:]), 32, u8(sig[:])) == C.SC_OK
}

// PubkeyOf returns the public key of a secret scalar (big endian). It
// takes the secret by pointer, so no Go frame holds a copy: a traceback
// prints the first bytes of an array argument. The core reads a copy in C
// memory, which PubkeyOf clears and frees; the caller clears *secret.
func PubkeyOf(secret *[32]byte) (backend.Pubkey, error) {
	sec := (*[32]byte)(C.malloc(32))
	defer func() {
		C.memset(unsafe.Pointer(sec), 0, 32)
		C.free(unsafe.Pointer(sec))
	}()
	*sec = *secret
	var pk backend.Pubkey
	if rc := C.sc_bls_pubkey((*C.uint8_t)(unsafe.Pointer(sec)), u8(pk[:])); rc != C.SC_OK {
		return pk, fmt.Errorf("core: %v", backend.Status(rc))
	}
	return pk, nil
}
