//go:build darwin

package main

// The linker flags of the macOS build. They are in a file of their own so
// that no Linux build compiles a line of it (scripts/check-cgo-os.sh).

/*
#cgo amd64 LDFLAGS: -L${SRCDIR}/../../../build/x86_64/lib -lblst
#cgo arm64 LDFLAGS: -L${SRCDIR}/../../../build/aarch64/lib -lblst
*/
import "C"
