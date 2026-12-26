//go:build darwin && dvt

package core

// The linker flags of the macOS build. They are in a file of their own so
// that no Linux build compiles a line of it (scripts/check-cgo-os.sh).

/*
#cgo amd64 LDFLAGS: -L${SRCDIR}/../../build/x86_64/lib -lsigner_core_dvt -lblst
#cgo arm64 LDFLAGS: -L${SRCDIR}/../../build/aarch64/lib -lsigner_core_dvt -lblst
*/
import "C"
