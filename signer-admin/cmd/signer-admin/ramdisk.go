package main

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// The macOS output folder check (splitcheck_darwin.go) reads the plists of
// hdiutil info and diskutil info with these. They have no build tag, so the
// tests run on every OS.

// ramDisks returns the whole disks (disk4) of the attached images whose
// image-path is ram://, from hdiutil info -plist.
func ramDisks(hdiutilInfo []byte) (map[string]bool, error) {
	v, err := parsePlist(hdiutilInfo)
	if err != nil {
		return nil, err
	}
	top, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("hdiutil info: not a dictionary")
	}
	images, ok := top["images"].([]any)
	if !ok && top["images"] != nil {
		return nil, errors.New("hdiutil info: images is not an array")
	}
	ram := map[string]bool{}
	for _, im := range images {
		d, _ := im.(map[string]any)
		path, _ := d["image-path"].(string)
		if !strings.HasPrefix(path, "ram://") {
			continue
		}
		entities, _ := d["system-entities"].([]any)
		for _, e := range entities {
			ed, _ := e.(map[string]any)
			dev, _ := ed["dev-entry"].(string)
			if w := wholeDisk(dev); w != "" {
				ram[w] = true
			}
		}
	}
	return ram, nil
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
