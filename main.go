package main

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	zip64ExtraID uint16 = 0x0001
	flagDataDesc uint16 = 0x0008
	sizeZip64    uint32 = 0xffffffff
	hdrSize             = 30
	maxNameLen          = 4096
)

var (
	sigLocal = []byte{0x50, 0x4b, 0x03, 0x04} // local file header
	sigDesc  = []byte{0x50, 0x4b, 0x07, 0x08} // data descriptor
)

// Offsets from start of local file header (signature at 0).
const (
	offFlags      = 6
	offMethod     = 8
	offCompSize   = 18
	offUncompSize = 22
	offNameLen    = 26
	offExtraLen   = 28
	offName       = 30
)

type entry struct {
	offset, nextOff          int
	name                     string
	method                   uint16
	compSize, uncompSize     uint64
	data                     []byte
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintf(os.Stderr, "usage: %s <file> <outdir>\n", os.Args[0])
		os.Exit(1)
	}
	outdir, err := filepath.Abs(os.Args[2])
	if err != nil {
		exit("outdir: %v", err)
	}
	if err := os.MkdirAll(outdir, 0755); err != nil {
		exit("outdir: %v", err)
	}
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		exit("read: %v", err)
	}
	scan(data, outdir)
}

func exit(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

func scan(data []byte, outdir string) {
	for i := 0; i+hdrSize <= len(data); i++ {
		e, ok := parseEntry(data, i)
		if !ok {
			continue
		}
		fmt.Printf("entry: %q (offset=0x%x, method=%d, comp=%d, uncomp=%d)\n",
			e.name, e.offset, e.method, e.compSize, e.uncompSize)
		if e.data != nil {
			if err := writeEntry(outdir, e); err != nil {
				fmt.Fprintf(os.Stderr, "skipping: %q - %v\n", e.name, err)
			}
		}
		i = e.nextOff - 1
	}
}

func parseEntry(data []byte, off int) (entry, bool) {
	if off+hdrSize > len(data) || !bytes.Equal(data[off:off+4], sigLocal) {
		return entry{}, false
	}
	nameLen := int(u16(data[off+offNameLen:]))
	extraLen := int(u16(data[off+offExtraLen:]))
	if nameLen == 0 || nameLen > maxNameLen || off+offName+nameLen+extraLen > len(data) {
		return entry{}, false
	}
	name := string(data[off+offName : off+offName+nameLen])
	if strings.IndexByte(name, 0) >= 0 {
		return entry{}, false
	}
	flags := u16(data[off+offFlags:])
	method := u16(data[off+offMethod:])
	comp32 := u32(data[off+offCompSize:])
	uncomp32 := u32(data[off+offUncompSize:])
	extra := data[off+offName+nameLen : off+offName+nameLen+extraLen]
	bodyOff := off + offName + nameLen + extraLen
	comp, uncomp := uint64(comp32), uint64(uncomp32)
	if zc, zu, ok := zip64Sizes(extra); ok {
		if comp32 == sizeZip64 || comp32 == 0 {
			comp = zc
		}
		if uncomp32 == sizeZip64 || uncomp32 == 0 {
			uncomp = zu
		}
	}
	if comp == 0 && uncomp == 0 && flags&flagDataDesc == 0 {
		return entry{}, false
	}
	bodyLen, tail, comp, uncomp, ok := bodyBounds(data, bodyOff, flags, method, comp, uncomp)
	if !ok || bodyLen == 0 {
		return entry{}, false
	}
	if comp == 0 {
		comp = uint64(bodyLen)
	}
	if uncomp == 0 && method == 0 {
		uncomp = uint64(bodyLen)
	}
	e := entry{
		offset: off, nextOff: bodyOff + bodyLen + tail,
		name: name, method: method, compSize: comp, uncompSize: uncomp,
	}
	if bodyOff+bodyLen <= len(data) {
		e.data = data[bodyOff : bodyOff+bodyLen]
	}
	return e, true
}

func zip64Sizes(extra []byte) (comp, uncomp uint64, ok bool) {
	for i := 0; i+4 <= len(extra); {
		id, n := u16(extra[i:]), int(u16(extra[i+2:]))
		i += 4
		if i+n > len(extra) {
			return 0, 0, false
		}
		if id == zip64ExtraID && n >= 16 {
			// Local header ZIP64 extra always carries both 64-bit sizes (16 bytes).
			return u64(extra[i+8 : i+16]), u64(extra[i : i+8]), true
		}
		i += n
	}
	return 0, 0, false
}

func bodyBounds(data []byte, bodyOff int, flags, method uint16, comp, uncomp uint64) (bodyLen, tail int, compOut, uncompOut uint64, ok bool) {
	compOut, uncompOut = comp, uncomp
	if flags&flagDataDesc != 0 {
		if comp > 0 {
			bl := int(comp)
			if bodyOff+bl > len(data) {
				return 0, 0, 0, 0, false
			}
			tail := 0
			if bodyOff+bl+4 <= len(data) && bytes.Equal(data[bodyOff+bl:bodyOff+bl+4], sigDesc) {
				tail = 16
			}
			return bl, tail, compOut, uncompOut, true
		}
		if bl, t, c, u, found := findDataDesc(data, bodyOff); found {
			if c > 0 {
				compOut, uncompOut = c, u
			}
			return bl, t, compOut, uncompOut, true
		}
		bl := len(data) - bodyOff
		return bl, 0, uint64(bl), uint64(bl), bl > 0
	}
	if comp > 0 {
		return int(comp), 0, compOut, uncompOut, true
	}
	if method == 0 && uncomp > 0 {
		return int(uncomp), 0, compOut, uncompOut, true
	}
	return 0, 0, 0, 0, false
}

// findDataDesc finds PK\x07\x08 after the body; sizes live in the descriptor,
// and the next local header (if any) follows immediately after.
func findDataDesc(data []byte, bodyOff int) (bodyLen, tail int, comp, uncomp uint64, ok bool) {
	for at := bodyOff; at+16 <= len(data); {
		rel := bytes.Index(data[at:], sigDesc)
		if rel < 0 {
			return 0, 0, 0, 0, false
		}
		desc := at + rel
		bodyLen = desc - bodyOff
		if bodyLen <= 0 {
			at = desc + 1
			continue
		}
		comp = uint64(u32(data[desc+8:]))
		uncomp = uint64(u32(data[desc+12:]))
		next := desc + 16
		if next == len(data) || bytes.Equal(data[next:next+4], sigLocal) {
			return bodyLen, 16, comp, uncomp, true
		}
		at = desc + 1
	}
	return 0, 0, 0, 0, false
}

func writeEntry(outdir string, e entry) error {
	path, err := safePath(outdir, e.name)
	if err != nil {
		return err
	}
	if strings.HasSuffix(e.name, "/") {
		return os.MkdirAll(path, 0755)
	}
	raw, err := decompress(e.method, e.data)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0644)
}

func safePath(outdir, name string) (string, error) {
	rel := filepath.Clean(filepath.FromSlash(name))
	if rel == "" || rel == "." {
		return "", fmt.Errorf("invalid entry name %q", name)
	}
	full, err := filepath.Abs(filepath.Join(outdir, rel))
	if err != nil {
		return "", err
	}
	relToOut, err := filepath.Rel(outdir, full)
	if err != nil || strings.HasPrefix(relToOut, "..") {
		return "", fmt.Errorf("path escapes outdir: %q", name)
	}
	return full, nil
}

func decompress(method uint16, raw []byte) ([]byte, error) {
	switch method {
	case 0:
		return raw, nil
	case 8:
		r := flate.NewReader(bytes.NewReader(raw))
		defer r.Close()
		return io.ReadAll(r)
	default:
		return nil, fmt.Errorf("unsupported method %d", method)
	}
}

func u16(b []byte) uint16 { return binary.LittleEndian.Uint16(b) }
func u32(b []byte) uint32 { return binary.LittleEndian.Uint32(b) }
func u64(b []byte) uint64 { return binary.LittleEndian.Uint64(b) }
