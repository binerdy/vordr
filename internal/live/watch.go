package live

import (
	"context"
	"math"
	"sync"
	"time"
)

const (
	// WatchTime: how long one watch message keeps a host watched; a client that looks on sends another before.
	WatchTime = 30 * time.Second

	volumesEvery = time.Minute
	firstLoad    = time.Second // the processors' first share needs two readings
	unitsTimeout = 20 * time.Second
	// unitsShare: where reading the units takes long, it is asked for so much less often that it takes at most a
	// twentieth of the time.
	unitsShare = 20
)

// pace is how often a watch reads. Whoever looks at many hosts at once gets the slow one.
type pace struct{ load, units time.Duration }

var (
	overview = pace{load: 15 * time.Second, units: time.Minute}
	detail   = pace{load: 5 * time.Second, units: 15 * time.Second}
)

// Watcher sends snapshots over one session while someone watches.
type Watcher struct {
	reader  *Reader
	send    func(Snapshot) error
	changed chan struct{}
	now     func() time.Time

	mu      sync.Mutex
	until   time.Time
	detail  time.Time // until when at the pace of detail
	running bool
}

func NewWatcher(r *Reader, send func(Snapshot) error) *Watcher {
	return &Watcher{reader: r, send: send, changed: make(chan struct{}, 1), now: time.Now}
}

// Watch sends snapshots until WatchTime from now; while it does already, for longer. With inDetail it reads more often
// for as long, whoever else watches. It ends with ctx.
func (w *Watcher) Watch(ctx context.Context, inDetail bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := w.now()
	w.until = now.Add(WatchTime)
	if inDetail {
		if w.running && !now.Before(w.detail) {
			w.Changed()
		}
		w.detail = w.until
	}
	if !w.running {
		w.running = true
		go w.run(ctx)
	}
}

// Changed makes a running watch read the units at once: a control job changed one.
func (w *Watcher) Changed() {
	select {
	case w.changed <- struct{}{}:
	default:
	}
}

// over ends the watch when its time is up; decided under the lock, so that a Watch right now starts another.
func (w *Watcher) over() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.now().Before(w.until) {
		return false
	}
	w.running = false
	return true
}

func (w *Watcher) pace() pace {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.now().Before(w.detail) {
		return detail
	}
	return overview
}

func (w *Watcher) stop() {
	w.mu.Lock()
	w.running = false
	w.mu.Unlock()
}

func (w *Watcher) run(ctx context.Context) {
	h := w.reader.Host
	var snap Snapshot
	var unitsAt, volumesAt time.Time
	var unitsTook time.Duration
	busy, total, known := h.CPU()
	wait := firstLoad
	for {
		if now := w.now(); unitsAt.IsZero() || now.Sub(unitsAt) >= max(w.pace().units, unitsShare*unitsTook) {
			rctx, cancel := context.WithTimeout(ctx, unitsTimeout)
			snap.Kinds = w.reader.Kinds()
			snap.Units, snap.Unread, snap.Cut = w.reader.Units(rctx)
			cancel()
			unitsAt = w.now()
			unitsTook = unitsAt.Sub(now)
		}
		if now := w.now(); volumesAt.IsZero() || now.Sub(volumesAt) >= volumesEvery {
			snap.Volumes, volumesAt = h.Volumes(), now
		}
		select {
		case <-ctx.Done():
			w.stop()
			return
		case <-w.changed:
			unitsAt, wait = time.Time{}, firstLoad
			continue
		case <-time.After(wait):
		}
		wait = w.pace().load
		if w.over() {
			return
		}
		b, t, ok := h.CPU()
		snap.CPU = nil
		if ok && known {
			snap.CPU = share(b-busy, t-total)
		}
		busy, total, known = b, t, ok
		snap.Memory = nil
		if m, ok := h.Memory(); ok {
			snap.Memory = &m
		}
		snap.At = w.now().UTC()
		if w.send(snap) != nil {
			w.stop()
			return
		}
	}
}

func share(busy, total uint64) *int {
	if total == 0 || busy > total {
		return nil
	}
	p := int(math.Round(float64(busy) * 100 / float64(total)))
	return &p
}
