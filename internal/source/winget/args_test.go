package winget

import (
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/psewar/vordr/internal/runner"
)

// Whoever watches the processes of the host must be able to read what the agent runs (ADR-0258): the script is the last
// argument as it is, and nothing before it says that it is encoded or lifts the execution policy.
func TestTheScriptIsReadableOnTheCommandLine(t *testing.T) {
	for _, script := range []string{withHeld([]string{"jqlang.jq"}), withIDs([]string{"jqlang.jq"})} {
		args := ScriptArgs(script)
		if args[len(args)-1] != script || args[len(args)-2] != "-Command" {
			t.Errorf("the script is not the command: %q", args)
		}
		for _, a := range args[:len(args)-1] {
			if l := strings.ToLower(a); strings.HasPrefix(l, "-e") && l != "-executionpolicy" || l == "bypass" || l == "unrestricted" {
				t.Errorf("argument %q", a)
			}
		}
	}
}

// PowerShell gets back exactly the script: quotes, backslashes before them, line breaks and characters beyond ASCII
// survive the command line, and the exit code comes through.
func TestPowerShellGetsTheScriptUnchanged(t *testing.T) {
	const text = `a "b" \"c\" \\"d" 'e' $f %PATH% ^& | > <` + "\näöü – ✓ \\"
	script := "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false\n" +
		"$text = @'\n" + text + "\n'@\n" +
		"[Console]::Out.Write($text.Replace(\"`r\", ''))\n" +
		"if (\"x\" -eq 'x') { exit 7 }\n"
	var ran []string
	for _, name := range []string{"pwsh", "powershell"} {
		path, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		ran = append(ran, name)
		for how, res := range map[string]runner.Result{
			"Run":   runner.Exec{}.Run(t.Context(), nil, path, ScriptArgs(script)...),
			"Lines": execLines{}.Lines(t.Context(), func(string) {}, path, ScriptArgs(script)...),
		} {
			if !res.Ran() || res.ExitCode != 7 || string(res.Stdout) != text {
				t.Errorf("%s through %s: exit %d, %v, stdout %q, stderr %q", name, how, res.ExitCode, res.Err, res.Stdout, res.Stderr)
			}
		}
	}
	if slices.Equal(ran, nil) {
		t.Skip("no PowerShell here")
	}
}
