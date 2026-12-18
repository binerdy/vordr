package inventory

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/psewar/vordr/internal/versions"
)

// elfWith builds the smallest ELF file debug/elf reads: a header and three sections, the null one, the names and
// the named section with data.
func elfWith(name string, data []byte) []byte {
	names := append([]byte("\x00.shstrtab\x00"+name), 0)
	le := binary.LittleEndian
	var b bytes.Buffer
	b.Write([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	namesOff := uint64(64)
	dataOff := namesOff + uint64(len(names))
	shOff := dataOff + uint64(len(data))
	for _, v := range []any{uint16(2), uint16(62), uint32(1), uint64(0), uint64(0), shOff, uint32(0), uint16(64),
		uint16(56), uint16(0), uint16(64), uint16(3), uint16(1)} {
		_ = binary.Write(&b, le, v)
	}
	b.Write(names)
	b.Write(data)
	section := func(nameAt, typ uint32, off, size uint64) {
		for _, v := range []any{nameAt, typ, uint64(0), uint64(0), off, size, uint32(0), uint32(0), uint64(1), uint64(0)} {
			_ = binary.Write(&b, le, v)
		}
	}
	section(0, 0, 0, 0)
	section(1, 3, namesOff, uint64(len(names)))
	section(11, 1, dataOff, uint64(len(data)))
	return b.Bytes()
}

func zlibbed(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zlib.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

const toolAudit = `{"packages":[
 {"name":"example-tool","version":"14.1.0","source":"crates.io","root":true,"dependencies":[1,2,3,4]},
 {"name":"regex","version":"1.10.2","source":"crates.io","dependencies":[]},
 {"name":"serde_derive","version":"1.0.190","source":"crates.io","kind":"build"},
 {"name":"internal-lib","version":"0.1.0","source":"local"},
 {"name":"forked","version":"0.3.0","source":"git"}]}`

// The crates of a cargo-auditable program: the installed crate direct, what it runs with via it; build-time crates and
// crates not from crates.io left out; files without the section passed over, a broken section skipped (ADR-0245).
func TestRustBinaries(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "example-tool"), string(elfWith(auditSection, zlibbed(t, toolAudit))))
	write(t, filepath.Join(dir, "plain"), string(elfWith(".text", []byte{0x90})))
	write(t, filepath.Join(dir, "broken"), string(elfWith(auditSection, []byte("not zlib"))))
	write(t, filepath.Join(dir, "notes.txt"), "text")
	if !isRustFolder(dir) || isRustFolder(t.TempDir()) {
		t.Fatal("isRustFolder")
	}
	loc := read("rust-usr-local-bin", KindRustBinaries, dir)
	want := []string{"example-tool@14.1.0!", "regex@1.10.2<example-tool"}
	if loc.Ecosystem != versions.CratesIO || loc.Code != "" || loc.Skipped != 1 || !slices.Equal(pkgs(loc), want) {
		t.Errorf("got %s %q skipped %d %v", loc.Ecosystem, loc.Code, loc.Skipped, pkgs(loc))
	}
	if read("x", KindRustBinaries, filepath.Join(dir, "missing")).Code != CodeUnreadable {
		t.Error("a missing folder is unreadable")
	}
}

// A Go program is no Rust program, and a folder of both gives a location for each when the hub takes both.
func TestRustBesideGo(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Skip("no path of the test binary")
	}
	raw, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write(t, filepath.Join(dir, "gotool"), string(raw))
	if isRustFolder(dir) {
		t.Fatal("a Go program read as a Rust one")
	}
	write(t, filepath.Join(dir, "example-tool"), string(elfWith(auditSection, zlibbed(t, toolAudit))))
	var got []string
	for _, l := range Collect(Options{Configured: []Configured{{ID: "tools", Path: dir}},
		Extra: []versions.Ecosystem{versions.Go, versions.CratesIO}}) {
		got = append(got, l.ID+" "+l.Kind)
	}
	if want := []string{"tools-go go-binaries", "tools-rust rust-binaries"}; !slices.Equal(got, want) {
		t.Errorf("got %v", got)
	}
}
