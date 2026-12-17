// Package wingettest runs the scripts that ask winget in a real PowerShell, with a stand-in for winget's module.
package wingettest

import (
	_ "embed"
	"encoding/base64"
	"os/exec"
	"testing"
	"unicode/utf16"

	"github.com/psewar/vordr/internal/runner"
	"github.com/psewar/vordr/internal/source/winget"
)

//go:embed fake.ps1
var fake string

// ScriptOf is the script that the arguments of winget.ScriptArgs run.
func ScriptOf(args []string) string {
	raw, err := base64.StdEncoding.DecodeString(args[len(args)-1])
	if err != nil {
		return ""
	}
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
	}
	return string(utf16.Decode(units))
}

// Answer is what script prints when winget lists the packages of fake.ps1. Without a PowerShell the test is skipped.
func Answer(t *testing.T, script string) runner.Result {
	t.Helper()
	for _, name := range []string{"pwsh", "powershell"} {
		if path, err := exec.LookPath(name); err == nil {
			return runner.Exec{}.Run(t.Context(), nil, path, winget.ScriptArgs(fake+"\n"+script)...)
		}
	}
	t.Skip("no PowerShell here: the scripts that ask winget are not run")
	return runner.Result{}
}
