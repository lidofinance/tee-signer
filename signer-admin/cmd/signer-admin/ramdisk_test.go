package main

import "testing"

const hdiutilInfo = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>framework</key>
	<string>671.100.2</string>
	<key>images</key>
	<array>
		<dict>
			<key>autodiskmount</key>
			<false/>
			<key>image-path</key>
			<string>ram://2097152</string>
			<key>system-entities</key>
			<array>
				<dict>
					<key>dev-entry</key>
					<string>/dev/disk4</string>
					<key>potentially-mountable</key>
					<true/>
				</dict>
			</array>
		</dict>
		<dict>
			<key>image-path</key>
			<string>/Users/op/shares.dmg</string>
			<key>system-entities</key>
			<array>
				<dict>
					<key>dev-entry</key>
					<string>/dev/disk6</string>
				</dict>
				<dict>
					<key>dev-entry</key>
					<string>/dev/disk6s1</string>
					<key>mount-point</key>
					<string>/Volumes/shares</string>
				</dict>
			</array>
		</dict>
	</array>
	<key>vendor</key>
	<string>Apple</string>
</dict>
</plist>
`

const apfsVolumeInfo = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>APFSContainerReference</key>
	<string>disk5</string>
	<key>APFSPhysicalStores</key>
	<array>
		<dict>
			<key>APFSPhysicalStore</key>
			<string>disk4</string>
		</dict>
	</array>
	<key>DeviceIdentifier</key>
	<string>disk5s1</string>
	<key>TotalSize</key>
	<integer>1073741824</integer>
</dict>
</plist>
`

func TestRAMDisks(t *testing.T) {
	ram, err := ramDisks([]byte(hdiutilInfo))
	if err != nil {
		t.Fatal(err)
	}
	if !ram["disk4"] || ram["disk6"] || len(ram) != 1 {
		t.Fatalf("RAM disks %v, want only disk4", ram)
	}
	for _, bad := range []string{"", "<plist><dict><key>images</key><string>x</string></dict></plist>", "<plist><dict><key>a</key></dict></plist>"} {
		if _, err := ramDisks([]byte(bad)); err == nil {
			t.Errorf("ramDisks(%q) = nil error", bad)
		}
	}
}

func TestAPFSPhysicalStore(t *testing.T) {
	store, err := apfsPhysicalStore([]byte(apfsVolumeInfo))
	if err != nil || store != "disk4" {
		t.Fatalf("store %q, %v; want disk4", store, err)
	}
	two := `<plist><dict><key>APFSPhysicalStores</key><array>
		<dict><key>APFSPhysicalStore</key><string>disk4</string></dict>
		<dict><key>APFSPhysicalStore</key><string>disk7s2</string></dict></array></dict></plist>`
	if _, err := apfsPhysicalStore([]byte(two)); err == nil {
		t.Error("a container on two physical stores passed")
	}
}

func TestWholeDisk(t *testing.T) {
	for in, want := range map[string]string{"/dev/disk4": "disk4", "disk4s1": "disk4", "/dev/disk12s3s1": "disk12", "map auto_home": "", "/dev/rdisk4": ""} {
		if got := wholeDisk(in); got != want {
			t.Errorf("wholeDisk(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRAMDiskFS(t *testing.T) {
	for fs, want := range map[string]bool{"apfs": true, "hfs": true, "macfuse": false, "osxfuse": false, "msdos": false, "smbfs": false, "": false} {
		if ramDiskFS[fs] != want {
			t.Errorf("ramDiskFS[%q] = %v, want %v", fs, ramDiskFS[fs], want)
		}
	}
}
