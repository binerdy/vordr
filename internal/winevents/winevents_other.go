//go:build !windows

package winevents

import (
	"context"
	"time"

	"github.com/psewar/vordr/internal/detection"
)

// Supported reports whether this platform can read events: only Windows can.
func Supported() bool {
	return false
}

// Start gives a watcher that never reads anything: its Take is always empty and names no channel.
func Start(ctx context.Context, _ []detection.Query, perMinute int, now func() time.Time) *Watcher {
	w := newWatcher(nil, perMinute, now)
	go func() {
		<-ctx.Done()
		close(w.done)
	}()
	return w
}
