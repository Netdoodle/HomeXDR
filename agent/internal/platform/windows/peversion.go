package windows

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf16"

	"github.com/Netdoodle/homexdr/shared/event"
)

// The version resource of an executable, read from an open file. GetFileVersionInfo only
// takes a path, so the details it returns could be another file's than the one whose
// identity the cache key holds. The parser is platform-neutral and tested on every OS;
// the files are whatever a user runs, so every offset and count is checked.

var errNoVersion = errors.New("no version resource")

const (
	rtVersion        = 16      // RT_VERSION
	maxVersionBytes  = 1 << 20 // real ones are a few KB
	maxPESections    = 96      // the Windows loader's own limit
	maxResourceNames = 4096    // entries read of one resource directory
	resourceSubdir   = 1 << 31 // the entry points to a directory
)

// readVersionInfo reads the string table of a file's version resource, the same
// fields Sysmon reports: OriginalFilename, CompanyName, ProductName, FileDescription and
// FileVersion. It reads the resource in the file itself, not in its language (.mui) file,
// whose OriginalFilename would be "Cmd.Exe.MUI" rather than "Cmd.Exe". It returns nil
// without an error for a version resource with none of them.
func readVersionInfo(r io.ReaderAt) (*event.PE, error) {
	b, err := versionResource(r)
	if err != nil {
		return nil, err
	}
	return parseVersionInfo(b), nil
}

func readAt(r io.ReaderAt, off int64, n int) ([]byte, error) {
	b := make([]byte, n)
	if got, err := r.ReadAt(b, off); got < n {
		if err == nil || err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return b, nil
}

// peSection maps addresses of the loaded image to the file.
type peSection struct{ addr, size, raw uint32 }

// versionResource finds and reads the RT_VERSION resource of a PE file.
func versionResource(r io.ReaderAt) ([]byte, error) {
	le := binary.LittleEndian
	dos, err := readAt(r, 0, 64)
	if err != nil {
		return nil, err
	}
	if dos[0] != 'M' || dos[1] != 'Z' {
		return nil, errors.New("not a PE file")
	}
	pe := int64(le.Uint32(dos[0x3c:]))
	h, err := readAt(r, pe, 24)
	if err != nil {
		return nil, err
	}
	if string(h[:4]) != "PE\x00\x00" {
		return nil, errors.New("not a PE file")
	}
	nsec, optSize := int(le.Uint16(h[6:])), int(le.Uint16(h[20:]))
	if nsec > maxPESections {
		return nil, fmt.Errorf("%d sections", nsec)
	}
	opt, err := readAt(r, pe+24, optSize)
	if err != nil {
		return nil, err
	}
	dirs := 0
	if len(opt) >= 2 {
		switch le.Uint16(opt) {
		case 0x10b: // PE32
			dirs = 96
		case 0x20b: // PE32+
			dirs = 112
		}
	}
	const resourceDir = 2 // IMAGE_DIRECTORY_ENTRY_RESOURCE
	if dirs == 0 || len(opt) < dirs+(resourceDir+1)*8 || le.Uint32(opt[dirs-4:]) <= resourceDir {
		return nil, errNoVersion
	}
	rsrc := le.Uint32(opt[dirs+resourceDir*8:])
	if rsrc == 0 {
		return nil, errNoVersion
	}
	st, err := readAt(r, pe+24+int64(optSize), nsec*40)
	if err != nil {
		return nil, err
	}
	var secs []peSection
	for i := range nsec {
		s := st[i*40:]
		secs = append(secs, peSection{addr: le.Uint32(s[12:]), size: le.Uint32(s[16:]), raw: le.Uint32(s[20:])})
	}
	at := func(addr uint32, n int) ([]byte, error) {
		for _, s := range secs {
			if addr >= s.addr && addr-s.addr < s.size {
				if d := addr - s.addr; uint64(n) <= uint64(s.size-d) {
					return readAt(r, int64(s.raw)+int64(d), n)
				}
			}
		}
		return nil, errors.New("resource outside the file")
	}
	// The directory has three levels: type, name, language. pick returns the first entry
	// with one of the wanted IDs, or the first entry when any will do.
	pick := func(off uint32, anyID bool, ids ...uint32) (uint32, error) {
		base := uint64(rsrc) + uint64(off)
		if base+16 > 1<<32-1 {
			return 0, errors.New("resource outside the file")
		}
		d, err := at(uint32(base), 16)
		if err != nil {
			return 0, err
		}
		n := min(int(le.Uint16(d[12:]))+int(le.Uint16(d[14:])), maxResourceNames)
		if n == 0 {
			return 0, errNoVersion
		}
		ents, err := at(uint32(base)+16, n*8)
		if err != nil {
			return 0, err
		}
		for _, id := range ids {
			for i := range n {
				if le.Uint32(ents[i*8:]) == id {
					return le.Uint32(ents[i*8+4:]), nil
				}
			}
		}
		if anyID {
			return le.Uint32(ents[4:]), nil
		}
		return 0, errNoVersion
	}
	names, err := pick(0, false, rtVersion)
	if err != nil {
		return nil, err
	}
	if names&resourceSubdir == 0 {
		return nil, errNoVersion
	}
	langs, err := pick(names&^resourceSubdir, true, 1) // VS_VERSION_INFO
	if err != nil {
		return nil, err
	}
	data := langs
	if langs&resourceSubdir != 0 {
		if data, err = pick(langs&^resourceSubdir, true, 0, 0x0409); err != nil { // neutral, US English
			return nil, err
		}
	}
	if data&resourceSubdir != 0 || uint64(rsrc)+uint64(data) > 1<<32-1 {
		return nil, errNoVersion
	}
	e, err := at(rsrc+data, 16)
	if err != nil {
		return nil, err
	}
	size := le.Uint32(e[4:])
	if size == 0 || size > maxVersionBytes {
		return nil, errNoVersion
	}
	return at(le.Uint32(e), int(size))
}

// versionNode is one block of a version resource: a length, a key, a value and blocks
// below it.
type versionNode struct {
	key      string
	valueLen int
	rest     []byte // the value, and after it the children
}

// nextVersionNode reads the block at the start of b and returns what follows it.
func nextVersionNode(b []byte) (n versionNode, next []byte, ok bool) {
	le := binary.LittleEndian
	if len(b) < 6 {
		return n, nil, false
	}
	size := int(le.Uint16(b))
	if size < 6 || size > len(b) {
		return n, nil, false
	}
	n.valueLen = int(le.Uint16(b[2:]))
	key, used := utf16Until0(b[6:size])
	n.key = strings.ToLower(key)
	n.rest = b[min(align4(6+used), size):size]
	return n, b[min(align4(size), len(b)):], true
}

func align4(n int) int { return (n + 3) &^ 3 }

// utf16Until0 decodes a string up to its terminator, and returns the bytes it used.
func utf16Until0(b []byte) (string, int) {
	var u []uint16
	for i := 0; i+2 <= len(b); i += 2 {
		c := binary.LittleEndian.Uint16(b[i:])
		if c == 0 {
			return string(utf16.Decode(u)), i + 2
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u)), len(b)
}

// eachVersionNode calls f for the blocks in b.
func eachVersionNode(b []byte, f func(versionNode)) {
	for {
		n, next, ok := nextVersionNode(b)
		if !ok {
			return
		}
		f(n)
		b = next
	}
}

func parseVersionInfo(b []byte) *event.PE {
	root, _, ok := nextVersionNode(b)
	if !ok || root.key != "vs_version_info" {
		return nil
	}
	tables := map[string]map[string]string{} // language and code page -> name -> value
	var order, langs []string
	eachVersionNode(root.rest[min(align4(root.valueLen), len(root.rest)):], func(n versionNode) {
		switch n.key {
		case "stringfileinfo":
			eachVersionNode(n.rest, func(t versionNode) {
				if tables[t.key] != nil {
					return
				}
				m := map[string]string{}
				tables[t.key], order = m, append(order, t.key)
				eachVersionNode(t.rest, func(s versionNode) {
					if _, dup := m[s.key]; !dup && s.valueLen > 0 {
						v, _ := utf16Until0(s.rest)
						m[s.key] = strings.TrimSpace(v)
					}
				})
			})
		case "varfileinfo":
			eachVersionNode(n.rest, func(v versionNode) {
				if v.key != "translation" {
					return
				}
				for t := v.rest[:min(v.valueLen, len(v.rest))]; len(t) >= 4; t = t[4:] {
					langs = append(langs, fmt.Sprintf("%04x%04x", binary.LittleEndian.Uint16(t), binary.LittleEndian.Uint16(t[2:])))
				}
			})
		}
	})
	// Common tables for files whose translation list is missing or wrong, then any.
	langs = append(langs, "040904b0", "040904e4", "04090000", "000004b0")
	for _, l := range append(langs, order...) {
		t := tables[l]
		pe := event.PE{
			OriginalFileName: t["originalfilename"],
			Company:          t["companyname"],
			Product:          t["productname"],
			Description:      t["filedescription"],
			FileVersion:      t["fileversion"],
		}
		if pe != (event.PE{}) {
			return &pe
		}
	}
	return nil
}
