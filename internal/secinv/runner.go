package secinv

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"slices"
	"strings"
)

// Runners of continuous integration that update themselves (ADR-0238). The Azure Pipelines agent and the GitHub Actions
// runner unpack each version into bin.<version> and externals.<version> side by side and point the links bin and
// externals at the one they run. The version before stays until a later update takes it away: its files keep the
// vulnerabilities of their version, and nothing starts them any more.
//
// A runner is found by its service, whose program lies in <folder>\bin. Another runner with the same layout plugs in
// through runnerPrograms.

// Runner is the folder of a self-updating runner, the version its links point to, and the versions beside it.
type Runner struct {
	Dir     string `json:"dir"`
	Service string `json:"service"` // the service that starts it
	// Current: the version both bin and externals link to; "" when they are no links, or do not lead to the folders of
	// one version beside them.
	Current string `json:"current"`
	// Beside: the versions whose folders lie beside the current one: older ones an update left, or a newer one while an
	// update is under way.
	Beside []RunnerVersion `json:"beside"`
}

// RunnerVersion is a version of a runner beside the one it runs: its folders bin.<version> and externals.<version>, as far
// as they are there.
type RunnerVersion struct {
	// Key names it as a job does (protocol.ScopeRunner, RunnerKey). Nothing of it becomes a path: the agent looks it up
	// among the versions it found itself.
	Key     string   `json:"key"`
	Version string   `json:"version"`
	Folders []string `json:"folders"` // names: bin.<version>, externals.<version>
	// UsedBy: what starts from its folders or has its files loaded.
	UsedBy []string `json:"usedBy"`
	// Removable: it is older than the version the runner runs, and nothing uses it as far as the inventory can tell.
	// Blocked says why not (Block constants, or the warning that leaves the check incomplete).
	Removable bool     `json:"removable"`
	Blocked   []string `json:"blocked"`
}

// Why a version beside the current one cannot be removed from here, besides BlockInUse.
const (
	BlockCurrentUnclear = "current_unclear" // bin and externals do not both link to the folders of one version
	BlockNotOlder       = "not_older"       // not older than the version the runner runs: an update may be under way
)

// runnerPrograms: the programs, in lower case, that a runner's service starts from <folder>\bin: the Azure Pipelines
// agent's and the GitHub Actions runner's.
var runnerPrograms = []string{"agentservice.exe", "runnerservice.exe"}

// versionFolder: bin.<version> or externals.<version>.
var versionFolder = regexp.MustCompile(`^(?i:(bin|externals))\.([0-9]{1,9}(?:\.[0-9]{1,9}){1,3})$`)

// RunnerKey is what a job names a version of a runner by: twelve hexadecimal digits of the SHA-256 of the runner's folder
// in lower case, a slash and the version.
func RunnerKey(dir, version string) string {
	sum := sha256.Sum256([]byte(pathKey(dir)))
	return hex.EncodeToString(sum[:6]) + "/" + version
}

// Runners reads only what judging the versions beside the runners' current ones needs.
func Runners(sys System) []Runner {
	inv := &inventory{sys: sys, env: readEnvironment(sys)}
	if !sys.Elevated() {
		inv.warn(WarnNotElevated)
	}
	inv.readStarters()
	inv.modules, _, _ = sys.Modules()
	inv.readRunners()
	return inv.runners
}

// readRunners finds the runners by their services and judges every version beside the current one.
func (inv *inventory) readRunners() {
	inv.runners = []Runner{}
	expand := func(s string) string { return expandPercent(s, inv.sys.Getenv) }
	for _, svc := range inv.sys.Services() {
		exe, _, ok := splitCommandLine(svc.ImagePath, expand)
		if !ok {
			continue
		}
		bin := dirOf(cleanPath(exe))
		dir := dirOf(bin)
		if !slices.Contains(runnerPrograms, strings.ToLower(baseOf(exe))) || !strings.EqualFold(baseOf(bin), "bin") ||
			!localPath(dir) || isDriveRoot(dir) || slices.ContainsFunc(inv.runners, func(r Runner) bool { return samePath(r.Dir, dir) }) {
			continue
		}
		if r, ok := inv.runner(dir, svc.Name); ok {
			inv.runners = append(inv.runners, r)
		}
	}
}

// runner reads one runner's folder: where its links lead, and which version folders lie beside them.
func (inv *inventory) runner(dir, service string) (Runner, bool) {
	entries, err := inv.sys.ReadDir(dir)
	if err != nil {
		return Runner{}, false
	}
	r := Runner{Dir: dir, Service: service, Beside: []RunnerVersion{}}
	linked := map[string]string{}  // bin, externals -> the version they link to
	folders := map[string]string{} // version folder in lower case -> its name; only folders of their own
	var versions []string
	for _, e := range entries {
		name := strings.ToLower(e.Name)
		switch m := versionFolder.FindStringSubmatch(e.Name); {
		case (name == "bin" || name == "externals") && e.Reparse:
			linked[name] = inv.linkedVersion(dir, joinPath(dir, e.Name), name)
		case m != nil && e.Dir && !e.Reparse:
			folders[name] = e.Name
			if !slices.Contains(versions, m[2]) {
				versions = append(versions, m[2])
			}
		}
	}
	if v := linked["bin"]; v != "" && v == linked["externals"] && folders["bin."+v] != "" && folders["externals."+v] != "" {
		r.Current = v
	}
	slices.SortFunc(versions, func(a, b string) int { c, _ := compareVersions(a, b); return c })
	for _, v := range versions {
		if v == r.Current {
			continue
		}
		rv := RunnerVersion{Key: RunnerKey(dir, v), Version: v, Folders: []string{}, UsedBy: []string{}, Blocked: []string{}}
		for _, kind := range []string{"bin", "externals"} {
			if f := folders[kind+"."+v]; f != "" {
				rv.Folders = append(rv.Folders, f)
			}
		}
		inv.judgeRunnerVersion(r, &rv)
		r.Beside = append(r.Beside, rv)
	}
	return r, true
}

// linkedVersion: the version a link bin or externals leads to, when it leads to its own kind of version folder beside it;
// "" otherwise.
func (inv *inventory) linkedVersion(dir, link, kind string) string {
	target, err := inv.sys.Readlink(link)
	if err != nil {
		return ""
	}
	if !localPath(cleanPath(target)) {
		target = joinPath(dir, target) // a link may be relative; anything else leads nowhere it could name
	}
	target = cleanPath(target)
	m := versionFolder.FindStringSubmatch(baseOf(target))
	if m == nil || !strings.EqualFold(m[1], kind) || !samePath(dirOf(target), dir) {
		return ""
	}
	return m[2]
}

// judgeRunnerVersion: a version beside the current one can go when it is older, nothing starts from its folders or has
// their files loaded, and the check was complete.
func (inv *inventory) judgeRunnerVersion(r Runner, v *RunnerVersion) {
	block := func(code string) {
		if !slices.Contains(v.Blocked, code) {
			v.Blocked = append(v.Blocked, code)
		}
	}
	in := func(path string) bool {
		return slices.ContainsFunc(v.Folders, func(f string) bool { return under(path, joinPath(r.Dir, f)) })
	}
	for _, s := range inv.starters {
		if in(s.Dir) {
			v.UsedBy = union(v.UsedBy, []string{s.Label()})
		}
	}
	for _, m := range inv.modules {
		if in(m.Path) {
			v.UsedBy = union(v.UsedBy, []string{m.Label})
		}
	}
	switch c, ok := compareVersions(v.Version, r.Current); {
	case r.Current == "":
		block(BlockCurrentUnclear)
	case !ok || c >= 0:
		block(BlockNotOlder)
	}
	if len(v.UsedBy) > 0 {
		block(BlockInUse)
	}
	for _, w := range olderWarnings {
		if slices.Contains(inv.warnings, w) {
			block(w)
		}
	}
	v.Removable = len(v.Blocked) == 0
}

// runnerPlace is where a path lies in a runner's folder.
type runnerPlace struct {
	runner *Runner
	// path: in a version folder. Below bin or externals, the same file in the folder they link to; as it was where that
	// is not known.
	path string
	// beside: the version beside the current one whose folder holds it. gone: it lies in a version folder the runner does
	// not have.
	beside *RunnerVersion
	gone   bool
}

// placeInRunner: where p lies when it lies in a version folder of a runner the inventory found, or below its links bin
// and externals.
func (inv *inventory) placeInRunner(p string) (runnerPlace, bool) {
	p = cleanPath(p)
	for i := range inv.runners {
		r := &inv.runners[i]
		if !under(p, r.Dir) || samePath(p, r.Dir) {
			continue
		}
		first, rest, _ := strings.Cut(p[len(cleanPath(r.Dir))+1:], `\`)
		kind, version := strings.ToLower(first), r.Current
		if m := versionFolder.FindStringSubmatch(first); m != nil {
			kind, version = strings.ToLower(m[1]), m[2]
		} else if kind != "bin" && kind != "externals" {
			return runnerPlace{}, false
		}
		place := runnerPlace{runner: r, path: p}
		if version == "" {
			return place, true // where the link leads is not known
		}
		folder := kind + "." + version
		place.path = joinPath(r.Dir, folder)
		if rest != "" {
			place.path = joinPath(place.path, rest)
		}
		if version != r.Current {
			j := slices.IndexFunc(r.Beside, func(v RunnerVersion) bool {
				return v.Version == version && slices.ContainsFunc(v.Folders, func(f string) bool { return strings.EqualFold(f, folder) })
			})
			if j < 0 {
				place.gone = true
			} else {
				place.beside = &r.Beside[j]
			}
		}
		return place, true
	}
	return runnerPlace{}, false
}

// leftByRunner: the folder of the runner whose version beside the current one holds path, "" when none does. What lies
// there no longer belongs to the program the runner's service starts.
func (inv *inventory) leftByRunner(path string) string {
	if place, ok := inv.placeInRunner(path); ok && (place.beside != nil || place.gone) {
		return place.runner.Dir
	}
	return ""
}

// runnerRemedy: a finding in a version a runner's update left goes with that version (ADR-0238).
func runnerRemedy(place runnerPlace, scopes Scopes) *Remedy {
	r, v := place.runner, place.beside
	runs := r.Current
	if runs == "" {
		runs = "a version its links do not tell"
	}
	rm := &Remedy{Kind: KindRemoveCandidate,
		Detail: "version " + v.Version + " of the runner in " + r.Dir + ", which runs " + runs + "; remove " + v.Version}
	switch {
	case !v.Removable:
		rm.Reason = ReasonStillNeeded
		rm.Detail += " (not from here: " + strings.Join(slices.Concat(v.Blocked, v.UsedBy), ", ") + ")"
	case !scopes.RemoveRunner:
		rm.Reason = ReasonRemoveNotAllowed
		rm.Detail += "; remove.older_runner_versions allows it"
	default:
		rm.Automatable, rm.Scope = true, "runner:"+v.Key
	}
	return rm
}
