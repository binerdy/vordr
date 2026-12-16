package protocol

import (
	"crypto/ed25519"
	"testing"
	"time"
)

// A dotnet scope names one of Microsoft's .NET packages in one version; nothing in it could be a path or an option.
func TestDotnetScopes(t *testing.T) {
	for s, ok := range map[string]bool{
		"dotnet:aspnetcore-8.0.31-x64":   true,
		"dotnet:runtime-10.0.16-x86":     true,
		"dotnet:desktop-9.0.23-x64":      true,
		"dotnet:hosting-8.0.34":          true,
		"dotnet:hosting-8.0.34-x64":      false, // the Hosting Bundle brings both architectures
		"dotnet:aspnetcore-8.0.31":       false,
		"dotnet:aspnetcore-8.0-x64":      false,
		"dotnet:aspnetcore-8.0.31-arm64": false,
		"dotnet:sdk-8.0.428-x64":         false,
		"dotnet:":                        false,
		"dotnet:runtime-8.0.1-x64 ":      false,
		"dotnet:..\\runtime-8.0.1-x64":   false,
		"dotnet:Runtime-8.0.1-x64":       false,
	} {
		sc, got := ParseScope(s)
		if got != ok || ok && (sc.Kind != ScopeDotnet || sc.String() != s || !ValidDotnetPackage(sc.Package)) {
			t.Errorf("%q: %+v %v, want %v", s, sc, got, ok)
		}
	}
}

// remove carries exactly one dotnet scope; an install never does, and no other verb carries a scope.
func TestRemoveJobParameters(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 2, 8, 0, 0, 0, time.UTC)
	const pkg = "dotnet:aspnetcore-8.0.31-x64"
	for name, c := range map[string]struct {
		job  Job
		want InvalidReason
	}{
		"a package":               {Job{Verb: VerbRemove, Scope: pkg}, InvalidNone},
		"with a reason":           {Job{Verb: VerbRemove, Scope: pkg, OutsideWindow: "finding"}, InvalidNone},
		"without a scope":         {Job{Verb: VerbRemove}, InvalidBadParameters},
		"an app":                  {Job{Verb: VerbRemove, Scope: "app:tool"}, InvalidBadParameters},
		"everything":              {Job{Verb: VerbRemove, Scope: "all"}, InvalidBadParameters},
		"with a target":           {Job{Verb: VerbRemove, Scope: pkg, Target: "x"}, InvalidBadParameters},
		"with a token":            {Job{Verb: VerbRemove, Scope: pkg, Token: "x"}, InvalidBadParameters},
		"an install of a package": {Job{Verb: VerbInstall, Scope: pkg}, InvalidBadParameters},
		"a check with a package":  {Job{Verb: VerbCheck, Scope: pkg}, InvalidBadParameters},
	} {
		c.job.ID, c.job.Node, c.job.IssuedAt, c.job.ExpiresAt = "j1", "n", now, now.Add(time.Minute)
		sj, err := SignJob(c.job, func(b []byte) []byte { return ed25519.Sign(priv, b) })
		if err != nil {
			t.Fatal(err)
		}
		if _, got := VerifyJob(sj, pub, "n", now, NewReplayGuard()); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
