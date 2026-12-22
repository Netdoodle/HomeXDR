package windows

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
	"unicode/utf16"

	"github.com/Netdoodle/homexdr/shared/event"
)

func u16z(s string) []byte {
	var b []byte
	for _, c := range append(utf16.Encode([]rune(s)), 0) {
		b = binary.LittleEndian.AppendUint16(b, c)
	}
	return b
}

func pad4(b []byte) []byte {
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// vnode builds a version resource block.
func vnode(key string, valueLen int, value []byte, children ...[]byte) []byte {
	b := pad4(append(make([]byte, 6), u16z(key)...))
	b = append(b, value...)
	for _, c := range children {
		b = append(pad4(b), c...)
	}
	binary.LittleEndian.PutUint16(b, uint16(len(b)))
	binary.LittleEndian.PutUint16(b[2:], uint16(valueLen))
	return b
}

func vstring(k, v string) []byte { return vnode(k, len(utf16.Encode([]rune(v)))+1, u16z(v)) }

func versionBlob(table, translation string, strs ...[]byte) []byte {
	var tr []byte
	if translation != "" {
		tr = []byte(translation)
	}
	return vnode("VS_VERSION_INFO", 52, make([]byte, 52),
		vnode("StringFileInfo", 0, nil, vnode(table, 0, nil, strs...)),
		vnode("VarFileInfo", 0, nil, vnode("Translation", len(tr), tr)))
}

// buildPE wraps a version resource in a minimal PE file with one section.
func buildPE(pe64 bool, res []byte) []byte {
	le := binary.LittleEndian
	const lfanew, secAddr, secRaw = 0x80, 0x1000, 0x400
	magic, optSize, dirs := uint16(0x10b), 224, 96
	if pe64 {
		magic, optSize, dirs = 0x20b, 240, 112
	}
	// Resource directory: type 16 -> name 1 -> language 0x409 -> data.
	var rs []byte
	dir := func(id, off uint32) {
		d := make([]byte, 24)
		le.PutUint16(d[14:], 1)
		le.PutUint32(d[16:], id)
		le.PutUint32(d[20:], off)
		rs = append(rs, d...)
	}
	dir(16, 24|1<<31)
	dir(1, 48|1<<31)
	dir(0x409, 72)
	rs = le.AppendUint32(rs, secAddr+88)
	rs = le.AppendUint32(rs, uint32(len(res)))
	rs = append(rs, make([]byte, 8)...)
	rs = append(rs, res...)

	f := make([]byte, secRaw)
	copy(f, "MZ")
	le.PutUint32(f[0x3c:], lfanew)
	h := f[lfanew:]
	copy(h, "PE\x00\x00")
	le.PutUint16(h[6:], 1)
	le.PutUint16(h[20:], uint16(optSize))
	opt := h[24:]
	le.PutUint16(opt, magic)
	le.PutUint32(opt[dirs-4:], 16)
	le.PutUint32(opt[dirs+16:], secAddr)
	le.PutUint32(opt[dirs+20:], uint32(len(rs)))
	sec := opt[optSize:]
	copy(sec, ".rsrc")
	le.PutUint32(sec[8:], uint32(len(rs)))
	le.PutUint32(sec[12:], secAddr)
	le.PutUint32(sec[16:], uint32(len(rs)))
	le.PutUint32(sec[20:], secRaw)
	return append(f, rs...)
}

func TestReadVersionInfo(t *testing.T) {
	strs := [][]byte{
		vstring("CompanyName", "Example Corp"), vstring("FileDescription", "Example tool "),
		vstring("FileVersion", "1.2.3"), vstring("OriginalFilename", "Tool.Exe"), vstring("ProductName", "Exämple"),
	}
	want := event.PE{Company: "Example Corp", Description: "Example tool", FileVersion: "1.2.3", OriginalFileName: "Tool.Exe", Product: "Exämple"}
	for _, c := range []struct {
		name string
		pe64 bool
		blob []byte
	}{
		{"64-bit", true, versionBlob("040904B0", "\x09\x04\xb0\x04", strs...)},
		{"32-bit", false, versionBlob("040904b0", "\x09\x04\xb0\x04", strs...)},
		{"wrong translation", true, versionBlob("040904E4", "\x07\x04\xb0\x04", strs...)},
		{"unlisted language", true, versionBlob("040704B0", "", strs...)},
	} {
		got, err := readVersionInfo(bytes.NewReader(buildPE(c.pe64, c.blob)))
		if err != nil || got == nil || *got != want {
			t.Errorf("%s: %+v, %v", c.name, got, err)
		}
	}
	if got, err := readVersionInfo(bytes.NewReader(buildPE(true, versionBlob("040904B0", "", vstring("Comments", "x"))))); got != nil || err != nil {
		t.Errorf("none of the fields: %+v, %v", got, err)
	}
}

func TestReadVersionInfoWithoutOne(t *testing.T) {
	noDir := buildPE(true, versionBlob("040904B0", ""))
	binary.LittleEndian.PutUint32(noDir[0x80+24+112+16:], 0)
	if _, err := readVersionInfo(bytes.NewReader(noDir)); !errors.Is(err, errNoVersion) {
		t.Errorf("no resource directory: %v", err)
	}
	for _, b := range [][]byte{nil, []byte("MZ"), []byte("#!/bin/sh\n"), bytes.Repeat([]byte{0xff}, 4096), append([]byte("MZ"), make([]byte, 4096)...)} {
		if pe, err := readVersionInfo(bytes.NewReader(b)); err == nil || pe != nil {
			t.Errorf("%.8q...: %+v, %v", b, pe, err)
		}
	}
}

// Broken and hostile files must end in an error or partial data, never a crash.
func FuzzReadVersionInfo(f *testing.F) {
	f.Add(buildPE(true, versionBlob("040904B0", "\x09\x04\xb0\x04", vstring("CompanyName", "x"))))
	f.Add(buildPE(false, versionBlob("040904B0", "\x09\x04\xb0\x04", vstring("CompanyName", "x"))))
	f.Fuzz(func(_ *testing.T, b []byte) {
		_, _ = readVersionInfo(bytes.NewReader(b))
		_ = parseVersionInfo(b)
	})
}
