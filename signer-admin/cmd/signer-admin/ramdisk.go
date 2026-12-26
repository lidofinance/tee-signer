package main

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// The macOS output folder check (splitcheck_darwin.go) reads the plists of
// hdiutil info and diskutil info with these. They have no build tag, so the
// tests run on every OS.

// ramImageRefusal says why disk (disk4) is not a RAM disk, from hdiutil info
// -plist. It returns "" when disk belongs to an attached image whose
// image-path is ram:// and which has no shadow file. hdiutil attach -shadow
// sends every write to the shadow file, which can be on the startup disk.
//
// hdiutil lists no shadow key for an image without one, so a key with
// "shadow" in its name, at any depth of the image's entry, refuses the image
// whatever its value.
//
// An image entry that does not name its disks is counted and passed over.
// It cannot make a disk pass: only an entry that names disk does, so with
// the image of disk unreadable the answer is a refusal. An unreadable entry
// of some other image does not stop split.
func ramImageRefusal(hdiutilInfo []byte, disk string) (string, error) {
	if disk == "" || wholeDisk(disk) != disk {
		return "", fmt.Errorf("hdiutil info: %q is not a whole disk", disk)
	}
	v, err := parsePlist(hdiutilInfo)
	if err != nil {
		return "", err
	}
	top, ok := v.(map[string]any)
	if !ok {
		return "", errors.New("hdiutil info: not a dictionary")
	}
	images, ok := top["images"].([]any)
	if !ok && top["images"] != nil {
		return "", errors.New("hdiutil info: images is not an array")
	}
	var image map[string]any
	unread := 0
	for _, im := range images {
		d, _ := im.(map[string]any)
		holds, readable := imageHolds(d, disk)
		if !holds {
			if !readable {
				unread++
			}
			continue
		}
		if image != nil {
			return "", fmt.Errorf("hdiutil info: two images hold %s", disk)
		}
		image = d
	}
	if image == nil {
		why := disk + " is not a ram:// image"
		switch unread {
		case 0:
		case 1:
			why += " (1 image entry of hdiutil info could not be read)"
		default:
			why += fmt.Sprintf(" (%d image entries of hdiutil info could not be read)", unread)
		}
		return why, nil
	}
	path, ok := image["image-path"].(string)
	if !ok {
		return "", fmt.Errorf("hdiutil info: the image of %s has no image-path string", disk)
	}
	if !strings.HasPrefix(path, "ram://") {
		return disk + " is not a ram:// image", nil
	}
	if k, v, found := shadowKey(image); found {
		return fmt.Sprintf("%s is a ram:// image with a shadow file (%s %v), which takes the writes", disk, k, v), nil
	}
	return "", nil
}

// imageHolds reports whether one of the image's system entities is disk or
// a part of it. The device name must match as a whole: disk40 and rdisk4
// are not disk4. readable is false when the entry is not a dictionary, has
// no system-entities array, or an entity has no dev-entry string.
func imageHolds(image map[string]any, disk string) (holds, readable bool) {
	entities, ok := image["system-entities"].([]any)
	if !ok {
		return false, false
	}
	readable = true
	for _, e := range entities {
		ed, _ := e.(map[string]any)
		dev, ok := ed["dev-entry"].(string)
		if !ok {
			readable = false
			continue
		}
		if wholeDisk(dev) == disk {
			holds = true
		}
	}
	return holds, readable
}

// shadowKey finds a dictionary key with "shadow" in its name in v or in any
// dictionary or array inside it. Keys are tried in sorted order.
func shadowKey(v any) (key string, value any, found bool) {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if strings.Contains(strings.ToLower(k), "shadow") {
				return k, t[k], true
			}
		}
		for _, k := range keys {
			if key, value, found = shadowKey(t[k]); found {
				return key, value, true
			}
		}
	case []any:
		for _, e := range t {
			if key, value, found = shadowKey(e); found {
				return key, value, true
			}
		}
	}
	return "", nil, false
}

// apfsPhysicalStore returns the one physical store (disk4) of an APFS
// volume, from diskutil info -plist.
func apfsPhysicalStore(diskutilInfo []byte) (string, error) {
	v, err := parsePlist(diskutilInfo)
	if err != nil {
		return "", err
	}
	top, _ := v.(map[string]any)
	stores, _ := top["APFSPhysicalStores"].([]any)
	if len(stores) != 1 {
		return "", fmt.Errorf("diskutil info: %d APFS physical stores, want 1", len(stores))
	}
	d, _ := stores[0].(map[string]any)
	store, _ := d["APFSPhysicalStore"].(string)
	if wholeDisk(store) == "" {
		return "", fmt.Errorf("diskutil info: APFS physical store %q", store)
	}
	return store, nil
}

// ramDiskFS are the file systems a RAM disk is formatted with. Any other
// type (a FUSE mount names its own device) is refused.
var ramDiskFS = map[string]bool{"apfs": true, "hfs": true}

var diskName = regexp.MustCompile(`^(?:/dev/)?(disk[0-9]+)(?:s[0-9]+)*$`)

// wholeDisk returns the whole disk of a device name: disk4 for /dev/disk4,
// disk4s1 or disk4s1s1, and "" for anything else.
func wholeDisk(dev string) string {
	if m := diskName.FindStringSubmatch(dev); m != nil {
		return m[1]
	}
	return ""
}

// parsePlist decodes an XML property list into map[string]any, []any,
// string (also for integer, real, date and data) and bool.
func parsePlist(b []byte) (any, error) {
	d := xml.NewDecoder(bytes.NewReader(b))
	for {
		tok, err := d.Token()
		if err != nil {
			return nil, fmt.Errorf("plist: %w", err)
		}
		if se, ok := tok.(xml.StartElement); ok {
			if se.Name.Local != "plist" {
				return nil, fmt.Errorf("plist: root element %s", se.Name.Local)
			}
			v, end, err := plistNext(d)
			if err != nil {
				return nil, err
			}
			if end {
				return nil, errors.New("plist: empty")
			}
			return v, nil
		}
	}
}

// plistNext reads the next value, or end = true at the parent's end tag.
func plistNext(d *xml.Decoder) (v any, end bool, err error) {
	for {
		tok, err := d.Token()
		if err != nil {
			return nil, false, fmt.Errorf("plist: %w", err)
		}
		switch t := tok.(type) {
		case xml.EndElement:
			return nil, true, nil
		case xml.StartElement:
			v, err := plistValue(d, t)
			return v, false, err
		}
	}
}

func plistValue(d *xml.Decoder, se xml.StartElement) (any, error) {
	switch se.Name.Local {
	case "dict":
		m := map[string]any{}
		for {
			k, end, err := plistNext(d)
			if err != nil {
				return nil, err
			}
			if end {
				return m, nil
			}
			key, ok := k.(plistKey)
			if !ok {
				return nil, errors.New("plist: dict entry without a key")
			}
			v, end, err := plistNext(d)
			if err != nil {
				return nil, err
			}
			if end {
				return nil, fmt.Errorf("plist: key %s without a value", key)
			}
			if _, ok := v.(plistKey); ok {
				return nil, fmt.Errorf("plist: key %s without a value", key)
			}
			m[string(key)] = v
		}
	case "array":
		var a []any
		for {
			v, end, err := plistNext(d)
			if err != nil {
				return nil, err
			}
			if end {
				return a, nil
			}
			a = append(a, v)
		}
	case "true", "false":
		if err := d.Skip(); err != nil {
			return nil, err
		}
		return se.Name.Local == "true", nil
	case "key", "string", "integer", "real", "date", "data":
		var s string
		if err := d.DecodeElement(&s, &se); err != nil {
			return nil, err
		}
		if se.Name.Local == "key" {
			return plistKey(s), nil
		}
		return s, nil
	}
	return nil, fmt.Errorf("plist: element %s", se.Name.Local)
}

type plistKey string
