package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/psewar/vordr/internal/epss"
	"github.com/psewar/vordr/internal/osv"
	"github.com/psewar/vordr/internal/wire"
)

type EPSSConfig struct {
	URL          string `yaml:"url"`
	RefreshHours int    `yaml:"refresh_hours"`
	StaleHours   int    `yaml:"stale_hours"`
}

const (
	defaultEPSSURL       = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
	defaultEPSSRefreshH  = 24
	defaultEPSSStaleH    = 72
	epssDownloadDeadline = 5 * time.Minute
	epssMinShare         = osvMinShare
)

func (e *EPSSConfig) applyDefaults() {
	if e.URL == "" {
		e.URL = defaultEPSSURL
	}
	if e.RefreshHours == 0 {
		e.RefreshHours = defaultEPSSRefreshH
	}
	if e.StaleHours == 0 {
		e.StaleHours = defaultEPSSStaleH
	}
}

func (e *EPSSConfig) check(osvOn bool) []string {
	var out []string
	if !osvOn {
		out = append(out, "epss: needs the osv section - the scores mark the findings of the OSV data, without it "+
			"there is nothing to mark; add osv or delete epss")
	}
	if u, err := url.Parse(e.URL); err != nil || u.Scheme != "https" || u.Host == "" {
		out = append(out, "epss.url: must be an https:// URL")
	}
	if e.RefreshHours < 1 || e.RefreshHours > 168 {
		out = append(out, "epss.refresh_hours: must be between 1 and 168")
	}
	if e.StaleHours < e.RefreshHours || e.StaleHours > 720 {
		out = append(out, "epss.stale_hours: must be at least refresh_hours and at most 720")
	}
	return out
}

const (
	EPSSDownloadFailed = OSVDownloadFailed
	EPSSBadFeed        = KEVBadFeed
	EPSSStoreFailed    = OSVStoreFailed
	EPSSImplausible    = KEVImplausible
)

type epssMeta struct {
	ETag         string    `json:"etag,omitempty"`
	LastModified string    `json:"last_modified,omitempty"`
	Checked      time.Time `json:"checked"`
	Code         string    `json:"code,omitempty"`
	Failed       time.Time `json:"failed,omitempty"`
}

type EPSS struct {
	dir    string
	cfg    EPSSConfig
	client *http.Client
	now    func() time.Time
	log    *log.Logger

	mu     sync.Mutex
	scores *epss.Scores
	meta   epssMeta
}

func NewEPSS(stateDir string, cfg EPSSConfig, now func() time.Time, logger *log.Logger) (*EPSS, error) {
	e := &EPSS{dir: filepath.Join(stateDir, "epss"), cfg: cfg, now: now, log: logger,
		client: &http.Client{Timeout: epssDownloadDeadline, CheckRedirect: httpsOnly}}
	if err := os.MkdirAll(e.dir, 0o700); err != nil {
		return nil, err
	}
	if raw, err := os.ReadFile(e.metaPath()); err == nil {
		_ = json.Unmarshal(raw, &e.meta) // a broken file only costs one download
	}
	if _, err := os.Stat(e.scoresPath()); errors.Is(err, fs.ErrNotExist) {
		e.meta.Checked, e.meta.ETag, e.meta.LastModified = time.Time{}, "", "" // a 304 must never leave the hub without data
		return e, nil
	}
	raw, err := os.ReadFile(e.scoresPath())
	if err != nil {
		return nil, err
	}
	s, err := epss.Parse(raw)
	if err != nil {
		logger.Printf("epss: kept scores unreadable, fetching anew: %v", err)
		e.meta.Checked, e.meta.ETag, e.meta.LastModified = time.Time{}, "", ""
		return e, nil
	}
	e.scores = s
	logger.Printf("epss: %s", s)
	return e, nil
}

// httpsOnly: the default URL redirects to the dated file; a redirect must not downgrade what check() demanded.
func httpsOnly(req *http.Request, via []*http.Request) error {
	if req.URL.Scheme != "https" {
		return fmt.Errorf("redirect to %s refused: not https", req.URL.Scheme)
	}
	if len(via) >= 10 {
		return errors.New("more than 10 redirects")
	}
	return nil
}

func (e *EPSS) scoresPath() string { return filepath.Join(e.dir, "scores.csv.gz") }
func (e *EPSS) metaPath() string   { return filepath.Join(e.dir, "meta.json") }

func (e *EPSS) Scores() *epss.Scores {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.scores
}

func (e *EPSS) Run(ctx context.Context, changed func()) {
	for {
		if e.due() && e.Refresh(ctx) {
			changed()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(osvTick):
		}
	}
}

func (e *EPSS) due() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	if e.meta.Code != "" && now.Sub(e.meta.Failed) < osvRetry {
		return false
	}
	return now.Sub(e.meta.Checked) >= time.Duration(e.cfg.RefreshHours)*time.Hour
}

type epssFetch struct {
	code               string
	err                error
	scores             *epss.Scores // nil: not modified
	etag, lastModified string
}

// Refresh reports whether the scores or the state code changed; a failure keeps the scores in use.
func (e *EPSS) Refresh(ctx context.Context) bool {
	e.mu.Lock()
	old, codeBefore := e.scores, e.meta.Code
	etag, lastModified := e.meta.ETag, e.meta.LastModified
	e.mu.Unlock()
	f := e.fetch(ctx, old, etag, lastModified)
	e.mu.Lock()
	m, now := &e.meta, e.now()
	switch {
	case f.code != "":
		m.Code, m.Failed = f.code, now
		e.log.Printf("epss: %s: %v", f.code, f.err)
	case f.scores == nil:
		m.Code, m.Checked = "", now
	default:
		m.Code, m.Checked, m.ETag, m.LastModified = "", now, f.etag, f.lastModified
		e.scores = f.scores
		e.log.Printf("epss: %s", f.scores)
	}
	changed := f.scores != nil || m.Code != codeBefore
	raw, _ := json.Marshal(m)
	e.mu.Unlock()
	if err := writeFileAtomic(e.metaPath(), raw); err != nil {
		e.log.Printf("epss: %v", err)
	}
	return changed
}

// fetch sends both validators: servers and mirrors honour one or the other. Go forwards them across the redirect to
// the dated file, whose ETag is the one remembered.
func (e *EPSS) fetch(ctx context.Context, old *epss.Scores, etag, lastModified string) epssFetch {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, e.cfg.URL, nil)
	if err != nil {
		return epssFetch{code: EPSSDownloadFailed, err: err}
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if lastModified != "" {
		req.Header.Set("If-Modified-Since", lastModified)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return epssFetch{code: EPSSDownloadFailed, err: err}
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotModified && old != nil:
		return epssFetch{}
	case resp.StatusCode != http.StatusOK:
		return epssFetch{code: EPSSDownloadFailed, err: fmt.Errorf("HTTP %d", resp.StatusCode)}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, epss.MaxFeedSize+1))
	switch {
	case err != nil:
		return epssFetch{code: EPSSDownloadFailed, err: err}
	case len(raw) > epss.MaxFeedSize:
		return epssFetch{code: EPSSDownloadFailed, err: fmt.Errorf("file larger than %d bytes", epss.MaxFeedSize)}
	}
	s, err := epss.Parse(raw)
	if err != nil {
		return epssFetch{code: EPSSBadFeed, err: err}
	}
	if why := implausibleScores(s, old); why != "" {
		return epssFetch{code: EPSSImplausible, err: errors.New(why)}
	}
	if err := writeFileAtomic(e.scoresPath(), raw); err != nil {
		return epssFetch{code: EPSSStoreFailed, err: err}
	}
	return epssFetch{scores: s, etag: resp.Header.Get("ETag"), lastModified: resp.Header.Get("Last-Modified")}
}

// implausibleScores: FIRST scores every published CVE and the population only grows, so a sharp drop is a broken
// publication; an older score date is a mirror or cache that went back.
func implausibleScores(s, old *epss.Scores) string {
	switch {
	case s.Len() == 0:
		return fmt.Sprintf("the file has no readable scores (%d unreadable)", s.Skipped)
	case old == nil:
		return ""
	case s.Len()*100 < old.Len()*epssMinShare:
		return fmt.Sprintf("%d scores, the scores in use have %d", s.Len(), old.Len())
	case s.ScoreDate.Before(old.ScoreDate):
		return fmt.Sprintf("scored %s, the scores in use %s", s.ScoreDate.Format(time.RFC3339),
			old.ScoreDate.Format(time.RFC3339))
	}
	return ""
}

func (e *EPSS) View() *wire.EPSSView {
	e.mu.Lock()
	defer e.mu.Unlock()
	v := &wire.EPSSView{State: OSVMissing, Code: e.meta.Code}
	if e.scores != nil {
		v.State = OSVOk
		if e.now().Sub(e.meta.Checked) > time.Duration(e.cfg.StaleHours)*time.Hour {
			v.State = OSVStale
		}
		checked, scored := e.meta.Checked, e.scores.ScoreDate
		v.Checked, v.ScoreDate = &checked, &scored
		v.ModelVersion, v.Entries = e.scores.ModelVersion, e.scores.Len()
	}
	return v
}

func markEPSS(fv *wire.FindingView, found []osv.Finding, s *epss.Scores) {
	var cves []string
	for _, f := range found {
		cves = append(cves, f.CVEs()...)
	}
	sc, ok := s.Highest(cves)
	if !ok {
		return
	}
	fv.EPSS, fv.EPSSPercentile, fv.EPSSCVE = &sc.EPSS, &sc.Percentile, sc.CVE
}
