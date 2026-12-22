package policy

import (
	"strings"
	"testing"

	"github.com/psewar/vordr/internal/detection"
	"github.com/psewar/vordr/internal/investigate"
)

func TestDetectionPolicy(t *testing.T) {
	defer func(was string) { goos = was }(goos)
	goos = "windows"
	c, issues := Parse([]byte("detection: {enabled: true}\n"))
	if len(issues) > 0 || !c.Detection.Enabled || c.Detection.MaxEventsPerMinute != detection.DefaultEventsPerMinute {
		t.Fatalf("%v %+v", issues, c.Detection)
	}
	c, _ = Parse(nil)
	if c.Detection.Enabled || c.Investigate != nil {
		t.Fatalf("on by default: %+v %+v", c.Detection, c.Investigate)
	}
	for name, raw := range map[string]string{
		"budget too high": "detection: {enabled: true, max_events_per_minute: 10001}\n",
		"budget negative": "detection: {max_events_per_minute: -1}\n",
		"typo":            "detection: {enable: true}\n",
	} {
		if _, issues := Parse([]byte(raw)); len(issues) == 0 {
			t.Errorf("%s: no issue", name)
		}
	}
	goos = "linux"
	if _, issues := Parse([]byte("detection: {enabled: true}\n")); len(issues) != 1 || issues[0].Field != "detection.enabled" {
		t.Fatalf("on Linux: %v", issues)
	}
}

func TestInvestigatePolicy(t *testing.T) {
	defer func(was string) { goos = was }(goos)
	goos = "windows"
	hash := strings.Repeat("a", 64)
	ok := "investigate:\n  output: 'D:\\vordr\\investigate'\n  webshells:\n    yara: {path: 'C:\\Tools\\yr.exe', sha256: " +
		hash + "}\n    rules: 'C:\\Tools\\webshells.yar'\n    folders: ['C:\\inetpub\\wwwroot']\n"
	c, issues := Parse([]byte(ok))
	if len(issues) > 0 || !c.Investigate.Allows(investigate.KindWebshells) || c.Investigate.Allows(investigate.KindTraces) ||
		c.Investigate.MaxMinutes != investigate.DefaultMaxMinutes {
		t.Fatalf("%v %+v", issues, c.Investigate)
	}
	if _, issues := Parse([]byte(strings.Replace(ok, `'D:\vordr\investigate'`, "relative", 1))); len(issues) != 1 ||
		issues[0].Field != "investigate.output" {
		t.Fatalf("the key as agent.yaml has it: %v", issues)
	}
	for name, raw := range map[string]string{
		"hash not hex":  strings.Replace(ok, hash, "nothex", 1),
		"relative tool": strings.Replace(ok, `C:\Tools\yr.exe`, `yr.exe`, 1),
		"unknown kind":  ok + "  memory: {}\n",
		"cpu too high":  ok + "  cpu_percent: 101\n",
	} {
		if _, issues := Parse([]byte(raw)); len(issues) == 0 {
			t.Errorf("%s: no issue", name)
		}
	}
}
