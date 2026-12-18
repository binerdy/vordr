package inventory

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/psewar/vordr/internal/versions"
)

func gemspec(t *testing.T, dir, name, version string, deps ...string) {
	t.Helper()
	s := "# -*- encoding: utf-8 -*-\n# stub: " + name + " " + version + " ruby lib\n\nGem::Specification.new do |s|\n" +
		"  s.name = \"" + name + "\".freeze\n  s.version = \"" + version + "\".freeze\n" +
		"  s.summary = \"s.name = \\\"not-this\\\"\".freeze\n"
	for i, d := range deps {
		if i%2 == 0 {
			s += "  s.add_runtime_dependency(%q<" + d + ">.freeze, [\">= 2.0\".freeze])\n"
		} else {
			s += "  s.add_dependency(%q<" + d + ">.freeze, [\"~> 1.0\".freeze])\n"
		}
	}
	s += "  s.add_development_dependency(%q<rake>.freeze, [\">= 0\".freeze])\nend\n"
	write(t, filepath.Join(dir, name+"-"+version+".gemspec"), s)
}

// The gems of a gem home from their specifications: direct what no other gem needs, the default gems that came with
// Ruby never direct, development dependencies not counted, a spec without name or version skipped (ADR-0246).
func TestGemHome(t *testing.T) {
	home := t.TempDir()
	specs := filepath.Join(home, "specifications")
	gemspec(t, specs, "example-web", "4.1.0", "rack", "example-json")
	gemspec(t, specs, "rack", "3.0.8")
	gemspec(t, specs, "example-json", "2.7.0.1")
	gemspec(t, specs, "rake", "13.1.0")
	gemspec(t, filepath.Join(specs, "default"), "net-imap", "0.4.9")
	write(t, filepath.Join(specs, "broken-1.0.gemspec"), "Gem::Specification.new do |s|\nend\n")
	loc := read("gems", KindGemHome, home)
	want := []string{"example-json@2.7.0.1", "example-web@4.1.0!", "net-imap@0.4.9", "rack@3.0.8", "rake@13.1.0!"}
	if loc.Ecosystem != versions.RubyGems || loc.Code != "" || loc.Skipped != 1 || !slices.Equal(pkgs(loc), want) {
		t.Errorf("got %s %q skipped %d %v", loc.Ecosystem, loc.Code, loc.Skipped, pkgs(loc))
	}
	if read("x", KindGemHome, t.TempDir()).Code != CodeUnreadable {
		t.Error("a folder without specifications is unreadable")
	}
}

// A Bundler project in a configured folder: its vendor/bundle gem home is the location, only for a hub with RubyGems.
func TestGemsOfABundlerProject(t *testing.T) {
	apps := t.TempDir()
	gemspec(t, filepath.Join(apps, "shop", "vendor", "bundle", "ruby", "3.3.0", "specifications"), "rack", "3.0.8")
	configured := []Configured{{ID: "apps", Path: filepath.Join(apps, "*")}}
	if locs := Collect(Options{Configured: configured}); len(locs) != 0 {
		t.Errorf("without RubyGems: %+v", locs)
	}
	locs := Collect(Options{Configured: configured, Extra: []versions.Ecosystem{versions.RubyGems}})
	if len(locs) != 1 || locs[0].ID != "apps-shop" || locs[0].Kind != KindGemHome || filepath.Base(locs[0].Path) != "3.3.0" {
		t.Errorf("with RubyGems: %+v", locs)
	}
}
