package main

import (
	"strings"
	"testing"
)

// The hdiutil info -plist fixtures follow the output of the DiskImages2
// framework (macOS 12 and later). The image keys and the system-entities
// layout are those of the sample in
// https://objective-see.org/blog/blog_0x70.html (framework 628.40.2), which
// has no shadow key for an image attached without a shadow file. The name
// shadow-path is the field of the text form of hdiutil info
// ("shadow-path : <none>", https://developer.apple.com/forums/thread/721232).
// The plist of a ram:// image attached with -shadow was not captured on a
// Mac, so the tests also cover other spellings and values of the key.

// hdiutilPlist is hdiutil info -plist with the given image entries.
func hdiutilPlist(images ...string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>framework</key>
	<string>671.100.2</string>
	<key>images</key>
	<array>` + strings.Join(images, "") + `
	</array>
	<key>revision</key>
	<string>671.100.2</string>
	<key>vendor</key>
	<string>Apple</string>
</dict>
</plist>
`
}

// hdiutilImage is one image entry. extra holds more keys of the image
// dictionary; devs are the dev-entry values of its system entities.
func hdiutilImage(path, extra string, devs ...string) string {
	var entities strings.Builder
	for _, dev := range devs {
		entities.WriteString(`
				<dict>
					<key>content-hint</key>
					<string></string>
					<key>dev-entry</key>
					<string>` + dev + `</string>
				</dict>`)
	}
	return `
		<dict>
			<key>autodiskmount</key>
			<false/>
			<key>blockcount</key>
			<integer>2097152</integer>
			<key>blocksize</key>
			<integer>512</integer>
			<key>diskimages2</key>
			<true/>
			<key>hdid-pid</key>
			<integer>1432</integer>
			<key>image-encrypted</key>
			<false/>
			<key>image-path</key>
			<string>` + path + `</string>
			<key>image-type</key>
			<string>read/write disk image</string>
			<key>owner-uid</key>
			<integer>501</integer>
			<key>removable</key>
			<true/>` + extra + `
			<key>system-entities</key>
			<array>` + entities.String() + `
			</array>
			<key>writeable</key>
			<true/>
		</dict>`
}

// rawImage is a short image entry: an image-path, unless path is "", and
// the given system entities as they are.
func rawImage(path, entities string) string {
	if path != "" {
		path = "<key>image-path</key><string>" + path + "</string>"
	}
	return "<dict>" + path + "<key>system-entities</key><array>" + entities + "</array></dict>"
}

func TestRAMImageRefusal(t *testing.T) {
	const ramPath, shadow = "ram://2097152", "\n\t\t\t<key>shadow-path</key>\n\t\t\t<string>/Users/op/ram.shadow</string>"
	ramDisk := hdiutilImage(ramPath, "", "/dev/disk4")
	dmg := hdiutilImage("/Users/op/shares.dmg", "", "/dev/disk6", "/dev/disk6s1")
	for _, c := range []struct {
		name, plist, disk string
		want              string // part of the refusal, "" for a RAM disk
		wantErr           bool
	}{
		{name: "RAM disk", plist: hdiutilPlist(ramDisk, dmg), disk: "disk4"},
		{name: "RAM disk with a partition map", plist: hdiutilPlist(hdiutilImage(ramPath, "", "/dev/disk4", "/dev/disk4s1", "/dev/disk4s2")), disk: "disk4"},
		{name: "image file", plist: hdiutilPlist(ramDisk, dmg), disk: "disk6", want: "disk6 is not a ram:// image"},
		{name: "not an image", plist: hdiutilPlist(ramDisk, dmg), disk: "disk9", want: "disk9 is not a ram:// image"},
		{name: "no images", plist: hdiutilPlist(), disk: "disk4", want: "disk4 is not a ram:// image"},
		{name: "no images key", plist: "<plist><dict><key>vendor</key><string>Apple</string></dict></plist>", disk: "disk4", want: "disk4 is not a ram:// image"},
		{name: "ram:// inside a file path", plist: hdiutilPlist(hdiutilImage("/Volumes/x/ram://2097152", "", "/dev/disk4")), disk: "disk4", want: "disk4 is not a ram:// image"},

		{name: "shadow file", plist: hdiutilPlist(hdiutilImage(ramPath, shadow, "/dev/disk4"), dmg), disk: "disk4", want: "shadow file (shadow-path /Users/op/ram.shadow)"},
		{name: "shadow file, partition", plist: hdiutilPlist(hdiutilImage(ramPath, shadow, "/dev/disk4", "/dev/disk4s1")), disk: "disk4", want: "shadow file"},
		{name: "empty shadow-path", plist: hdiutilPlist(hdiutilImage(ramPath, "<key>shadow-path</key><string></string>", "/dev/disk4")), disk: "disk4", want: "shadow file"},
		{name: "shadow-path <none>", plist: hdiutilPlist(hdiutilImage(ramPath, "<key>shadow-path</key><string>&lt;none&gt;</string>", "/dev/disk4")), disk: "disk4", want: "shadow file"},
		{name: "shadow-path false", plist: hdiutilPlist(hdiutilImage(ramPath, "<key>shadow-path</key><false/>", "/dev/disk4")), disk: "disk4", want: "shadow file"},
		{name: "shadow-path dictionary", plist: hdiutilPlist(hdiutilImage(ramPath, "<key>shadow-path</key><dict/>", "/dev/disk4")), disk: "disk4", want: "shadow file"},
		{name: "other shadow key", plist: hdiutilPlist(hdiutilImage(ramPath, "<key>ShadowFiles</key><array><string>/Users/op/ram.shadow</string></array>", "/dev/disk4")), disk: "disk4", want: "shadow file (ShadowFiles"},
		{name: "shadow file on another image", plist: hdiutilPlist(ramDisk, hdiutilImage("/Users/op/shares.dmg", shadow, "/dev/disk6"), hdiutilImage(ramPath, shadow, "/dev/disk7")), disk: "disk4"},

		{name: "shadow key in a system entity", plist: hdiutilPlist(rawImage(ramPath, `<dict><key>dev-entry</key><string>/dev/disk4</string><key>shadow-path</key><string>/Users/op/ram.shadow</string></dict>`)), disk: "disk4", want: "shadow file (shadow-path /Users/op/ram.shadow)"},
		{name: "shadow key two levels down", plist: hdiutilPlist(hdiutilImage(ramPath, "<key>backing</key><array><dict><key>kind</key><string>ram</string></dict><dict><key>shadow-files</key><array><string>/Users/op/ram.shadow</string></array></dict></array>", "/dev/disk4")), disk: "disk4", want: "shadow file (shadow-files"},
		{name: "shadow in a value only", plist: hdiutilPlist(hdiutilImage(ramPath, "<key>volume-name</key><string>shadow</string>", "/dev/disk4")), disk: "disk4"},

		// The device name must match as a whole: disk40 is not disk4.
		{name: "RAM disk at disk40, disk4 asked", plist: hdiutilPlist(hdiutilImage(ramPath, "", "/dev/disk40", "/dev/disk40s1")), disk: "disk4", want: "disk4 is not a ram:// image"},
		{name: "RAM disk at disk4, disk40 asked", plist: hdiutilPlist(ramDisk), disk: "disk40", want: "disk40 is not a ram:// image"},
		{name: "raw device of the disk", plist: hdiutilPlist(hdiutilImage(ramPath, "", "/dev/rdisk4")), disk: "disk4", want: "disk4 is not a ram:// image"},

		// An entry that cannot be read does not stop split while another
		// entry holds the disk. Alone it leaves the disk without an image.
		{name: "other image is a string", plist: hdiutilPlist(ramDisk, "<string>x</string>"), disk: "disk4"},
		{name: "other image without system-entities", plist: hdiutilPlist(ramDisk, "<dict><key>image-path</key><string>/Users/op/a.dmg</string></dict>"), disk: "disk4"},
		{name: "other image with a broken entity", plist: hdiutilPlist(rawImage("/Users/op/a.dmg", "<dict><key>content-hint</key><string></string></dict>"), ramDisk), disk: "disk4"},
		{name: "other image with a shadow file, without system-entities", plist: hdiutilPlist(ramDisk, "<dict><key>image-path</key><string>"+ramPath+"</string><key>shadow-path</key><string>/Users/op/ram.shadow</string></dict>"), disk: "disk4"},
		{name: "broken entity next to the disk's entity", plist: hdiutilPlist(rawImage(ramPath, "<dict><key>dev-entry</key><string>/dev/disk4</string></dict><string>x</string>")), disk: "disk4"},
		{name: "only image without system-entities", plist: hdiutilPlist("<dict><key>image-path</key><string>" + ramPath + "</string></dict>"), disk: "disk4", want: "disk4 is not a ram:// image (1 image entry of hdiutil info could not be read)"},
		{name: "system-entities is a string", plist: hdiutilPlist("<dict><key>image-path</key><string>" + ramPath + "</string><key>system-entities</key><string>/dev/disk4</string></dict>"), disk: "disk4", want: "could not be read"},
		{name: "entity is a string", plist: hdiutilPlist(rawImage(ramPath, "<string>/dev/disk4</string>")), disk: "disk4", want: "could not be read"},
		{name: "entity without dev-entry", plist: hdiutilPlist(rawImage(ramPath, "<dict><key>content-hint</key><string></string></dict>")), disk: "disk4", want: "could not be read"},
		{name: "dev-entry is not a string", plist: hdiutilPlist(rawImage(ramPath, "<dict><key>dev-entry</key><true/></dict>")), disk: "disk4", want: "could not be read"},
		{name: "two unreadable images", plist: hdiutilPlist("<string>x</string>", "<dict/>", dmg), disk: "disk4", want: "disk4 is not a ram:// image (2 image entries of hdiutil info could not be read)"},

		{name: "empty output", plist: "", disk: "disk4", wantErr: true},
		{name: "cut off", plist: hdiutilPlist(ramDisk)[:400], disk: "disk4", wantErr: true},
		{name: "not a dictionary", plist: "<plist><array/></plist>", disk: "disk4", wantErr: true},
		{name: "key without a value", plist: "<plist><dict><key>a</key></dict></plist>", disk: "disk4", wantErr: true},
		{name: "images is a string", plist: "<plist><dict><key>images</key><string>x</string></dict></plist>", disk: "disk4", wantErr: true},
		{name: "no image-path", plist: hdiutilPlist(rawImage("", "<dict><key>dev-entry</key><string>/dev/disk4</string></dict>")), disk: "disk4", wantErr: true},
		{name: "image-path is not a string", plist: hdiutilPlist("<dict><key>image-path</key><dict/><key>system-entities</key><array><dict><key>dev-entry</key><string>/dev/disk4</string></dict></array></dict>"), disk: "disk4", wantErr: true},
		{name: "two images hold the disk", plist: hdiutilPlist(ramDisk, ramDisk), disk: "disk4", wantErr: true},
		{name: "empty disk", plist: hdiutilPlist(ramDisk), disk: "", wantErr: true},
		{name: "partition as the disk", plist: hdiutilPlist(ramDisk), disk: "disk4s1", wantErr: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			why, err := ramImageRefusal([]byte(c.plist), c.disk)
			if c.wantErr {
				if err == nil {
					t.Fatalf("refusal %q and no error, want an error", why)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if (c.want == "") != (why == "") || !strings.Contains(why, c.want) {
				t.Fatalf("refusal %q, want %q", why, c.want)
			}
		})
	}
}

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
