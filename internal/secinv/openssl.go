package secinv

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
)

// OpenSSL: the libraries and the program under the names OpenSSL builds for Windows have carried since 0.9.8.
var opensslName = regexp.MustCompile(`(?i)^(lib(ssl|crypto).*\.dll|libeay32\.dll|ssleay32\.dll|openssl\.exe)$`)

// Files an OpenSSL installation brings besides them: its engines and providers, and the uninstaller.
var opensslPart = regexp.MustCompile(`(?i)^((capi|dasync|fips|legacy|loader_attic|ossltest|padlock)\.dll|unins\d+\.exe)$`)

// codeFile: files that can load a library, programs and libraries (Python's .pyd included).
var codeFile = regexp.MustCompile(`(?i)\.(exe|dll|pyd)$`)

// maxBeside: how many programs beside a library are named.
const maxBeside = 3

// programsBeside: what lies in the folder of an OpenSSL library and is not OpenSSL's own, programs first. Windows looks
// for a library in the folder of the program that loads it before anywhere else, so each of them may need it, running
// or not.
func programsBeside(sys System, library string) []string {
	entries, err := sys.ReadDir(dirOf(library))
	if err != nil {
		return []string{}
	}
	programs, libraries := []string{}, []string{}
	for _, e := range entries {
		switch {
		case e.Dir || !codeFile.MatchString(e.Name) || opensslName.MatchString(e.Name) || opensslPart.MatchString(e.Name):
		case !reportable(e.Name): // the hub would refuse the whole inventory
		case strings.HasSuffix(strings.ToLower(e.Name), ".exe"):
			programs = append(programs, "program "+e.Name)
		default:
			libraries = append(libraries, "library "+e.Name)
		}
	}
	slices.Sort(programs)
	slices.Sort(libraries)
	out := append(programs, libraries...)
	if n := len(out) - maxBeside; n > 0 {
		out = append(out[:maxBeside], fmt.Sprintf("%d more", n))
	}
	return out
}

// embeddedVersion: the version OpenSSL compiles into libcrypto ("OpenSSL 3.0.13 30 Jan 2024").
var embeddedPattern = regexp.MustCompile(`OpenSSL ([0-9]+\.[0-9]+\.[0-9]+[a-z]?)\s`)

const (
	// MaxHashBytes bounds the files the inventory hashes and searches; OpenSSL's are a few megabytes.
	MaxHashBytes = 256 << 20
	chunk        = 1 << 20
	overlap      = 64
)

// embeddedVersion reads a file for the version OpenSSL compiles in, for builds without a version resource. "" when
// none is found within MaxHashBytes.
func embeddedVersion(r io.Reader) string {
	buf := make([]byte, 0, chunk+overlap)
	var read int64
	for read < MaxHashBytes {
		n, err := io.ReadFull(r, buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		read += int64(n)
		if m := embeddedPattern.FindSubmatch(buf); m != nil {
			return string(m[1])
		}
		if err != nil {
			return ""
		}
		keep := buf[len(buf)-overlap:]
		buf = append(buf[:0], keep...)
	}
	return ""
}

// hashFile: SHA-256 of a file up to MaxHashBytes; "" when it is larger or cannot be read.
func hashFile(sys System, path string) string {
	f, err := sys.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, MaxHashBytes+1))
	if err != nil || n > MaxHashBytes {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// embeddedOf opens a file and reads its embedded OpenSSL version.
func embeddedOf(sys System, path string) string {
	f, err := sys.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	return embeddedVersion(f)
}
