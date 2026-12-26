//go:build darwin

package main

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"syscall"

	"github.com/lidofinance/tee-signer/signer-admin/internal/lockdown"
)

// osSwaps is empty: macOS has no /proc/swaps and no supported way to turn
// swap off.
const osSwaps = ""

// osSwapEncrypted reads whether macOS encrypts its swap (vm.swapusage).
// split refuses to run when it does not, or when the reading fails
// (checkSwapEncrypted).
var osSwapEncrypted = lockdown.SwapEncrypted

// checkOutFS refuses a folder that is not on a RAM disk, so the shares never
// reach a disk. The volume's device, or for APFS its one physical store
// (diskutil info), must be an attached image whose path is ram:// and which
// has no shadow file (hdiutil info). The startup disk is refused first, by
// its mount point.
func checkOutFS(dir string) error {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return err
	}
	on, from, fs := statfsString(st.Mntonname[:]), statfsString(st.Mntfromname[:]), statfsString(st.Fstypename[:])
	if on == "/" || strings.HasPrefix(on, "/System/Volumes/") {
		return fmt.Errorf("%s is on the startup disk (%s); split writes the shares only to a RAM disk", dir, on)
	}
	notRAM := func(why string) error {
		return fmt.Errorf("%s is on %s (%s, %s), %s; split writes the shares only to a RAM disk (signer-admin/README.md)", dir, on, from, fs, why)
	}
	if !ramDiskFS[fs] {
		return notRAM("not an APFS or HFS+ volume")
	}
	disk := wholeDisk(from)
	if disk == "" {
		return notRAM("not a local disk")
	}
	if fs == "apfs" {
		out, err := exec.Command("/usr/sbin/diskutil", "info", "-plist", from).Output()
		if err != nil {
			return fmt.Errorf("diskutil info %s: %w", from, withStderr(err))
		}
		store, err := apfsPhysicalStore(out)
		if err != nil {
			return notRAM(err.Error())
		}
		disk = wholeDisk(store)
	}
	out, err := exec.Command("/usr/bin/hdiutil", "info", "-plist").Output()
	if err != nil {
		return fmt.Errorf("hdiutil info: %w", withStderr(err))
	}
	why, err := ramImageRefusal(out, disk)
	if err != nil {
		return err
	}
	if why != "" {
		return notRAM(why)
	}
	return nil
}

// withStderr adds a failed command's stderr to its error.
func withStderr(err error) error {
	var ee *exec.ExitError
	if errors.As(err, &ee) && len(ee.Stderr) > 0 {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(ee.Stderr)))
	}
	return err
}

// statfsString is the C string in a name field of syscall.Statfs_t.
func statfsString(f []int8) string {
	b := make([]byte, 0, len(f))
	for _, c := range f {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	return string(b)
}
