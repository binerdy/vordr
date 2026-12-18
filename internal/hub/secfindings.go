package hub

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/psewar/vordr/internal/epss"
	"github.com/psewar/vordr/internal/kev"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/secinv"
	"github.com/psewar/vordr/internal/wire"
)

// Security findings through the hub (design/security-findings.md 6, ADR-0216): the agent of a Windows host sends its
// security inventory (system_inventory), an approved client with role operate hands the hub the host's findings list
// (/v1/ha findings), and the hub checks the one against the other with secinv.Match - the function the command on the
// host uses - after every new list and every new inventory. Nothing of the list reaches the agent; the hub reads
// nothing on the host. The host view shows the result (HostView.SecurityFindings).

// Bounds of a system_inventory (ADR-0195), beyond wire.MaxSystemInventory for the whole message. Every field is
// bounded by its kind, so that a field a newer agent adds is bounded too: a text as a path, a list, a map, a number.
// Out of a bound, the whole inventory is refused and the host keeps its last one: a trimmed inventory would make
// findings look fixed or gone that were only cut off.
const (
	maxSecinvList = 10_000 // entries of a list: products, packages, applications, libraries, a runtime's users
	maxSecinvMap  = 1024   // entries of a map: the apps of the policy
	// A file's size in bytes, the only int64 of the inventory (openssl[].size): OpenSSL's libraries are megabytes,
	// beyond maxCount, and refusing them refused the inventory of every host with OpenSSL.
	maxSecinvBytes = 1 << 40
)

// SecurityFindings keeps, per host, its last security inventory and the findings list a client handed the hub, and the
// check of the one against the other. Both are kept on disk (one file per host in <state_dir>/security), so that a
// restart keeps them, as the register keeps the hosts.
type SecurityFindings struct {
	dir string
	now func() time.Time
	log *log.Logger

	mu    sync.Mutex
	hosts map[string]*securityHost
	// marks: the KEV catalog and the EPSS scores the views mark their findings with (ADR-0242); nil until SetMarks.
	marks func() (*kev.Catalog, *epss.Scores)
}

// securityHost is what the hub keeps of one host, as its file holds it; view is computed from it.
type securityHost struct {
	InventoryAt *time.Time        `json:"inventory_at,omitempty"`
	Inventory   *secinv.Inventory `json:"inventory,omitempty"`
	ListAt      *time.Time        `json:"list_at,omitempty"`
	List        []secinv.Finding  `json:"list,omitempty"`
	// UnusedSince: per .NET package (secinv.DotnetPackage.ID) the first of the inventories in a row that found neither a
	// use nor an application that would take it (ADR-0228).
	UnusedSince map[string]time.Time `json:"unused_since,omitempty"`
	view        *wire.SecurityFindingsView
	gen         uint64 // counts the changes, so that only the newest one's check becomes the view (update)
}

// matchFindings is secinv.Match; a variable so that a test can make a check take as long as at the bounds.
var matchFindings = secinv.Match

// NewSecurityFindings loads what an earlier hub kept in stateDir, bounded as it would be when it came now: what is out
// of bounds is left out, with one line in the service log.
func NewSecurityFindings(stateDir string, now func() time.Time, logger *log.Logger) (*SecurityFindings, error) {
	s := &SecurityFindings{dir: filepath.Join(stateDir, "security"), now: now, log: logger,
		hosts: map[string]*securityHost{}}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, err
	}
	files, err := filepath.Glob(filepath.Join(s.dir, "*.json"))
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		node := strings.TrimSuffix(filepath.Base(f), ".json")
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var h securityHost
		if err := json.Unmarshal(raw, &h); err != nil || !nodePattern.MatchString(node) {
			logger.Printf("security findings: %s unreadable, left out: %v", f, err)
			continue
		}
		if h.Inventory != nil {
			if o := boundSystemInventory(h.Inventory); !o.taken() {
				logger.Printf("security findings: stored inventory of %s out of bounds, left out: %v", node, o.notTaken())
				h.Inventory, h.InventoryAt = nil, nil
			}
		}
		if field, why := findingsListBound(h.List); field != "" {
			logger.Printf("security findings: stored list of %s out of bounds, left out: %s %s", node, field, why)
			h.List, h.ListAt = nil, nil
		}
		h.view = securityView(&h, now(), nil, nil)
		s.hosts[node] = &h
	}
	return s, nil
}

// SetInventory keeps a host's newest security inventory and checks its list against it.
func (s *SecurityFindings) SetInventory(node string, in secinv.Inventory) error {
	at := s.now().UTC()
	return s.update(node, func(h *securityHost) {
		h.UnusedSince = unusedSince(h.UnusedSince, in.Dotnet.Packages, at)
		h.Inventory, h.InventoryAt = &in, &at
	})
}

// unusedSince carries the times over to an inventory of now: a package keeps its time while nothing takes it, and one
// in use, or gone, loses it. The map is new each time: a check of the last state may still read the old one.
func unusedSince(last map[string]time.Time, packages []secinv.DotnetPackage, now time.Time) map[string]time.Time {
	out := map[string]time.Time{}
	for _, p := range packages {
		if !protocol.ValidDotnetPackage(p.ID) || slices.Contains(p.Blocked, secinv.BlockInUse) ||
			slices.Contains(p.Blocked, secinv.BlockUnhosted) {
			continue
		}
		out[p.ID] = now
		if t, ok := last[p.ID]; ok {
			out[p.ID] = t
		}
	}
	return out
}

// Removable: the .NET packages the host's last inventory finds unused, when its policy lets a job remove them.
func (s *SecurityFindings) Removable(node string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.hosts[node]
	if h == nil || h.Inventory == nil || !h.Inventory.Scopes.RemoveDotnet {
		return nil
	}
	var out []string
	for _, p := range h.Inventory.Dotnet.Packages {
		if len(out) < wire.MaxSecurityPackages && p.Removable && protocol.ValidDotnetPackage(p.ID) && !slices.Contains(out, p.ID) {
			out = append(out, p.ID)
		}
	}
	return out
}

// Older: the older copies of the host's last inventory, which a job may uninstall only where removable says so too: the
// host's policy allows it, and a job can name the copy (ADR-0236).
func (s *SecurityFindings) Older(node string) (copies []secinv.OlderCopy, removable []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.hosts[node]
	if h == nil || h.Inventory == nil {
		return nil, nil
	}
	copies = h.Inventory.OlderCopies
	if !h.Inventory.Scopes.RemoveOlder {
		return copies, nil
	}
	for _, c := range copies {
		if len(removable) < wire.MaxOlderBeside && c.Removable && protocol.ValidOlderCopy(c.Key()) &&
			!slices.Contains(removable, c.Key()) {
			removable = append(removable, c.Key())
		}
	}
	return copies, removable
}

// SetList keeps a host's findings list, replacing the last one, and checks it against the host's inventory; an empty
// list drops the host's list.
// RunnerVersions: the versions a runner's update left that the host's last inventory finds removable, when its policy
// lets a job take them away (ADR-0238).
func (s *SecurityFindings) RunnerVersions(node string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.hosts[node]
	if h == nil || h.Inventory == nil || !h.Inventory.Scopes.RemoveRunner {
		return nil
	}
	var out []string
	for _, r := range h.Inventory.Runners {
		for _, v := range r.Beside {
			if len(out) < wire.MaxRunnerVersions && v.Removable && protocol.ValidRunnerVersion(v.Key) && !slices.Contains(out, v.Key) {
				out = append(out, v.Key)
			}
		}
	}
	return out
}

func (s *SecurityFindings) SetList(node string, list []secinv.Finding) error {
	at := s.now().UTC()
	return s.update(node, func(h *securityHost) {
		if len(list) == 0 {
			h.List, h.ListAt = nil, nil
			return
		}
		h.List, h.ListAt = list, &at
	})
}

// update changes a host's data and stores it under the lock, and checks the list against the inventory outside it: a
// check takes up to 500 findings with 32 paths each through every entry of the inventory, seconds at the bounds, and the
// views of all other hosts wait for the lock. The view of the newest change is kept; an older check that ends later
// is dropped. Until the check ends, the host shows its last view.
func (s *SecurityFindings) update(node string, change func(h *securityHost)) error {
	s.mu.Lock()
	h := s.hosts[node]
	if h == nil {
		h = &securityHost{}
		s.hosts[node] = h
	}
	change(h)
	h.gen++
	gen, data := h.gen, *h
	path := filepath.Join(s.dir, node+".json")
	if h.Inventory == nil && h.List == nil {
		delete(s.hosts, node)
		err := os.Remove(path)
		s.mu.Unlock()
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	err := saveList(path, h)
	marks := s.marks
	s.mu.Unlock()
	s.check(node, h, gen, data, marks)
	return err
}

// check computes the view of data outside the lock and keeps it while data is still the host's newest change.
func (s *SecurityFindings) check(node string, h *securityHost, gen uint64, data securityHost, marks func() (*kev.Catalog, *epss.Scores)) {
	var cat *kev.Catalog
	var scores *epss.Scores
	if marks != nil {
		cat, scores = marks()
	}
	view := securityView(&data, s.now(), cat, scores) // the inventory and the list are replaced, never changed in place
	s.mu.Lock()
	if s.hosts[node] == h && h.gen == gen {
		h.view = view
	}
	s.mu.Unlock()
}

// SetMarks gives the views the source of the KEV catalog and the EPSS scores, and marks every host's view with them.
func (s *SecurityFindings) SetMarks(marks func() (*kev.Catalog, *epss.Scores)) {
	s.mu.Lock()
	s.marks = marks
	s.mu.Unlock()
	s.Remark()
}

// Remark checks every host's list again with the newest catalog and scores; a new catalog or new scores call it. A
// host changed meanwhile keeps the view of its change.
func (s *SecurityFindings) Remark() {
	type job struct {
		node string
		h    *securityHost
		gen  uint64
		data securityHost
	}
	s.mu.Lock()
	marks := s.marks
	jobs := make([]job, 0, len(s.hosts))
	for node, h := range s.hosts {
		jobs = append(jobs, job{node, h, h.gen, *h})
	}
	s.mu.Unlock()
	for _, j := range jobs {
		s.check(j.node, j.h, j.gen, j.data, marks)
	}
}

// Forget drops what the hub keeps of a host (the host was forgotten at the hub).
func (s *SecurityFindings) Forget(node string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.hosts, node)
	_ = os.Remove(filepath.Join(s.dir, node+".json")) // absent already is just as good
}

// View is the check of a host's list against its inventory; nil while either is missing. The caller does not change it.
func (s *SecurityFindings) View(node string) *wire.SecurityFindingsView {
	s.mu.Lock()
	defer s.mu.Unlock()
	if h := s.hosts[node]; h != nil {
		return h.view
	}
	return nil
}

// securityView checks h's list against its inventory, as of now (the support of a .NET major version ends by date), and
// marks each finding from the CVEs of its list entry with cat and scores where they are not nil (ADR-0242).
func securityView(h *securityHost, now time.Time, cat *kev.Catalog, scores *epss.Scores) *wire.SecurityFindingsView {
	if h.Inventory == nil || h.List == nil {
		return nil
	}
	v := &wire.SecurityFindingsView{ListAt: *h.ListAt, InventoryAt: *h.InventoryAt,
		Findings: []wire.SecurityFindingView{}, Runtimes: []wire.SecurityRuntimeView{}, Packages: []wire.SecurityPackageView{},
		UnreadableProcesses: firstOf(h.Inventory.Scan.UnreadableProcessNames, wire.MaxSecurityProcesses)}
	for i, c := range matchFindings(*h.Inventory, h.List, now) {
		switch c.Status {
		case secinv.StatusPresent:
			v.Counts.Present++
		case secinv.StatusFixed:
			v.Counts.Fixed++
		case secinv.StatusNotFound:
			v.Counts.NotFound++
		default:
			v.Counts.Unknown++
		}
		if len(v.Findings) < wire.MaxSecurityFindings {
			fv := wire.SecurityFindingView{Software: c.Software, Vendor: c.Vendor,
				Version: c.Version, CVECount: c.CVECount, TaskIDs: c.TaskIDs, Status: c.Status, Product: c.Product,
				Remedy: c.Remedy, Packages: c.Packages}
			markSecurityFinding(&fv, cveIDs(h.List[i]), cat, scores)
			v.Findings = append(v.Findings, fv)
		}
	}
	for _, r := range h.Inventory.Dotnet.Runtimes {
		if len(v.Runtimes) == wire.MaxSecurityRuntimes {
			break
		}
		v.Runtimes = append(v.Runtimes, wire.SecurityRuntimeView{Name: r.Name, Version: r.Version,
			Architecture: r.Architecture, Assessment: r.Assessment, Support: r.Support, SupportEnds: r.SupportEnds,
			SupersededBy: r.SupersededBy,
			UsedBy:       firstOf(r.UsedBy, wire.MaxSecurityRuntimeUsers), LoadedBy: firstOf(r.LoadedBy, wire.MaxSecurityRuntimeUsers)})
	}
	for _, p := range h.Inventory.Dotnet.Packages {
		if len(v.Packages) == wire.MaxSecurityPackages {
			break
		}
		if !protocol.ValidDotnetPackage(p.ID) {
			continue // no command could name it
		}
		v.Packages = append(v.Packages, packageView(p, h.UnusedSince))
	}
	fitView(v)
	return v
}

// cveIDs: the CVE ids of a list entry, as the scanner wrote them.
func cveIDs(f secinv.Finding) []string {
	ids := make([]string, 0, len(f.CVEs))
	for _, c := range f.CVEs {
		ids = append(ids, c.ID)
	}
	return ids
}

func markSecurityFinding(fv *wire.SecurityFindingView, cves []string, cat *kev.Catalog, scores *epss.Scores) {
	if cat != nil {
		if m := cat.Match(cves); m.Listed() {
			fv.KnownExploited, fv.KEVCVEs, fv.KEVAdded, fv.KEVRansomware = true, m.CVEs, m.Added, m.Ransomware
		}
	}
	if scores != nil {
		if sc, ok := scores.Highest(cves); ok {
			fv.EPSS, fv.EPSSPercentile, fv.EPSSCVE = &sc.EPSS, &sc.Percentile, sc.CVE
		}
	}
}

func packageView(p secinv.DotnetPackage, since map[string]time.Time) wire.SecurityPackageView {
	few := func(list []string) []string { return firstOf(list, wire.MaxSecurityRuntimeUsers) }
	out := wire.SecurityPackageView{ID: p.ID, Name: p.Name, Version: p.Version, Releases: few(p.Releases),
		SharedWith: few(p.SharedWith), UsedBy: few(p.UsedBy), LoadedBy: few(p.LoadedBy),
		UnhostedApplications: few(p.UnhostedApplications), SupersededBy: p.SupersededBy, Removable: p.Removable,
		Blocked: few(p.Blocked), Doubts: few(p.Doubts)}
	if t, ok := since[p.ID]; ok {
		out.UnusedSince = &t
	}
	return out
}

func firstOf(list []string, n int) []string {
	return append([]string{}, list[:min(len(list), n)]...)
}

// shortDetail: how much of a remedy's text a view keeps when it has to shrink.
const shortDetail = 200

// fitView keeps a view within wire.MaxSecurityFindingsBytes: every host view goes to every client, a snapshot holds
// them all, and a client reads at most wire.MaxMessage. When it is larger, the remedies' texts are shortened, the
// runtimes and packages keep 3 users and processes each, then the last findings are left out, then the last runtimes,
// then the last packages - Cut says so, the counts stay complete.
func fitView(v *wire.SecurityFindingsView) {
	size := func(x any) int {
		raw, _ := json.Marshal(x)
		return len(raw)
	}
	total := size(v)
	if total <= wire.MaxSecurityFindingsBytes {
		return
	}
	v.Cut = true
	for i := range v.Findings {
		if r := v.Findings[i].Remedy; r != nil && utf8.RuneCountInString(r.Detail) > shortDetail {
			r.Detail = string([]rune(r.Detail)[:shortDetail]) + "…" // the remedy is this view's own (Match)
		}
	}
	for i := range v.Runtimes {
		v.Runtimes[i].UsedBy, v.Runtimes[i].LoadedBy = firstOf(v.Runtimes[i].UsedBy, 3), firstOf(v.Runtimes[i].LoadedBy, 3)
	}
	for i := range v.Packages {
		p := &v.Packages[i]
		p.UsedBy, p.LoadedBy = firstOf(p.UsedBy, 3), firstOf(p.LoadedBy, 3)
		p.UnhostedApplications, p.SharedWith = firstOf(p.UnhostedApplications, 3), firstOf(p.SharedWith, 3)
	}
	total = size(v)
	for total > wire.MaxSecurityFindingsBytes && len(v.Findings) > 0 {
		total -= size(v.Findings[len(v.Findings)-1]) + 1 // and its comma
		v.Findings = v.Findings[:len(v.Findings)-1]
	}
	// The runtimes come from the agent, each text up to maxPathLen: they alone can be larger than the view may be.
	for total > wire.MaxSecurityFindingsBytes && len(v.Runtimes) > 0 {
		total -= size(v.Runtimes[len(v.Runtimes)-1]) + 1
		v.Runtimes = v.Runtimes[:len(v.Runtimes)-1]
	}
	for total > wire.MaxSecurityFindingsBytes && len(v.Packages) > 0 {
		total -= size(v.Packages[len(v.Packages)-1]) + 1
		v.Packages = v.Packages[:len(v.Packages)-1]
	}
}

// findingsListBound: the field of a findings list out of its bound and why (the codes of secinv.ListError), "" when
// the list is within them: at most wire.MaxSecurityFindings findings, each within wire.FindingBounds.
func findingsListBound(list []secinv.Finding) (field, why string) {
	if len(list) > wire.MaxSecurityFindings {
		return "findings", dropTooMany
	}
	for i, f := range list {
		var le *secinv.ListError
		if err := secinv.CheckFinding(fmt.Sprintf("findings[%d]", i), f, wire.FindingBounds); errors.As(err, &le) {
			return le.Field, le.Code
		}
	}
	return "", ""
}

// boundSystemInventory checks every field of an inventory by its kind - texts as paths (maxPathLen bytes, UTF-8, no
// control character), lists and maps by their entries, numbers from 0 - and the format. It refuses the whole
// inventory at the first field out of its bound; it changes nothing.
func boundSystemInventory(in *secinv.Inventory) *outOfBounds {
	o := newOutOfBounds()
	if in.Format != secinv.Format {
		o.refuse("format", dropValue)
		return o
	}
	boundValue(reflect.ValueOf(in).Elem(), "", o)
	return o
}

func boundValue(v reflect.Value, field string, o *outOfBounds) {
	if !o.taken() {
		return
	}
	switch v.Kind() {
	case reflect.String:
		s := v.String()
		switch {
		case len(s) > maxPathLen:
			o.refuse(field, dropTooLong)
		case !utf8.ValidString(s) || strings.ContainsFunc(s, unicode.IsControl):
			o.refuse(field, dropCharacters)
		}
	case reflect.Int:
		o.refuse(field, rangeBound(int(v.Int()), maxCount))
	case reflect.Int64:
		if n := v.Int(); n < 0 || n > maxSecinvBytes {
			o.refuse(field, dropValue)
		}
	case reflect.Float64:
		if f := v.Float(); math.IsNaN(f) || f < 0 || f > maxCount {
			o.refuse(field, dropValue)
		}
	case reflect.Bool:
	case reflect.Pointer:
		if !v.IsNil() {
			boundValue(v.Elem(), field, o)
		}
	case reflect.Slice:
		if o.refuse(field, entriesBound(v.Len(), maxSecinvList)) {
			return
		}
		for i := range v.Len() {
			boundValue(v.Index(i), field+"[]", o)
		}
	case reflect.Map:
		if o.refuse(field, entriesBound(v.Len(), maxSecinvMap)) {
			return
		}
		for it := v.MapRange(); it.Next(); {
			boundValue(it.Key(), field+"{}", o)
			boundValue(it.Value(), field+"{}", o)
		}
	case reflect.Struct:
		t := v.Type()
		for i := range t.NumField() {
			name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
			if field != "" {
				name = field + "." + name
			}
			boundValue(v.Field(i), name, o)
		}
	default:
		o.refuse(field, dropValue) // a kind the inventory does not hold; a test keeps it so
	}
}

// findingsMessage is wire.Findings as the hub reads it: the list stays raw until takeFindings decodes it.
type findingsMessage struct {
	RequestID string          `json:"request_id"`
	Node      string          `json:"node"`
	Findings  json.RawMessage `json:"findings"`
}

// decodeFindings decodes a raw findings list one finding at a time and stops after wire.MaxSecurityFindings (true):
// 4 MiB of empty findings would be some hundred MiB in memory. Absent or null is the empty list.
func decodeFindings(raw json.RawMessage) ([]secinv.Finding, bool, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, false, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('[') {
		return nil, false, errors.New("findings: not a list")
	}
	list := []secinv.Finding{}
	for dec.More() {
		if len(list) == wire.MaxSecurityFindings {
			return nil, true, nil
		}
		var f secinv.Finding
		if err := dec.Decode(&f); err != nil {
			return nil, false, err
		}
		list = append(list, f)
	}
	return list, false, nil
}

// haFindings takes a client's findings list that is decoded already (takeFindings).
func (s *Server) haFindings(sess *haSession, f wire.Findings) wire.FindingsResult {
	res, _ := s.takeFindings(sess, f.RequestID, f.Node, func() ([]secinv.Finding, bool, error) {
		return f.Findings, false, nil
	})
	return res
}

// takeFindings takes a client's findings list for a host: only from an approved client with role operate or admin, for
// an approved host, within the bounds, whole or not at all (ADR-0216). decode is called only after the client and the
// host are checked, so that a client that may not hand in a list makes the hub hold none of it; it reports a list
// beyond wire.MaxSecurityFindings (true) before it holds more. The answer comes at once; the host's view follows.
// false: the list is no list of findings, a protocol violation.
func (s *Server) takeFindings(sess *haSession, requestID, node string,
	decode func() ([]secinv.Finding, bool, error)) (wire.FindingsResult, bool) {
	res := wire.FindingsResult{T: wire.TFindingsResult, RequestID: requestID}
	fields := map[string]any{"client": sess.name, "request_id": requestID}
	refused := func(code AdminCode) (wire.FindingsResult, bool) {
		fields["code"] = code
		s.Events.Log(node, "findings_refused", fields)
		res.Code = string(code)
		return res, true
	}
	client, ok := s.approvedClient(sess)
	switch {
	case !ok:
		return refused(AdminClientNotApproved)
	case !RoleAllowsFindings(client.Role):
		fields["role"] = EffectiveRole(client.Role)
		return refused(AdminRoleForbids)
	}
	if e, ok := s.Reg.Get(node); !ok || e.State != wire.StateApproved {
		return refused(AdminUnknownNode)
	}
	list, tooMany, err := decode()
	if err != nil {
		return res, false
	}
	field, why := "findings", dropTooMany
	if !tooMany {
		field, why = findingsListBound(list)
	}
	if field != "" {
		fields["field"], fields["why"] = field, why
		return refused(AdminBadRequest)
	}
	if err := s.Security.SetList(node, list); err != nil {
		s.Log.Printf("security findings: %v", err)
		return refused(AdminStoreFailed)
	}
	fields["findings"] = len(list)
	s.Events.Log(node, "findings", fields)
	s.changed(node)
	res.Code = string(AdminOK)
	return res, true
}
