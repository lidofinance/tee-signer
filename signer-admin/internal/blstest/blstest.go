// Package blstest signs a message with a BLS secret key, for tests that
// make what a validator key signs outside a signer: the owner signature
// of an SSV keyshares file. No tool imports it; the signer core signs
// typed messages only.
package blstest

/*
#cgo CFLAGS: -I${SRCDIR}/../../../signer-core/third_party/blst/bindings
#cgo linux,amd64 LDFLAGS: -L${SRCDIR}/../../../build/x86_64/lib -lblst
#cgo linux,arm64 LDFLAGS: -L${SRCDIR}/../../../build/aarch64/lib -lblst
#include <stddef.h>
#include <stdint.h>
#include "blst.h"

static void blstest_sign(const uint8_t sk[32], const uint8_t *msg, size_t n, uint8_t out[96]) {
	static const uint8_t dst[] = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
	blst_scalar s;
	blst_p2 h, sig;
	blst_scalar_from_bendian(&s, sk);
	blst_hash_to_g2(&h, msg, n, dst, sizeof dst - 1, NULL, 0);
	blst_sign_pk_in_g1(&sig, &h, &s);
	blst_p2_compress(out, &sig);
}
*/
import "C"

import (
	"unsafe"

	cloud "github.com/lidofinance/tee-signer/signer-protocol"
)

// Sign is the signature of the secret key sk (big endian) over the
// 32-byte message msg, as an Ethereum validator key signs a signing root.
func Sign(sk [32]byte, msg cloud.Root) cloud.Signature {
	var out cloud.Signature
	C.blstest_sign((*C.uint8_t)(unsafe.Pointer(&sk[0])), (*C.uint8_t)(unsafe.Pointer(&msg[0])), C.size_t(len(msg)),
		(*C.uint8_t)(unsafe.Pointer(&out[0])))
	return out
}
