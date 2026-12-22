package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/psewar/vordr/internal/live"
)

// showLive prints one snapshot as the hub would get it: the way to try the patterns of agent.yaml.
func showLive(cfgPath string, out io.Writer) int {
	cfg, ok := loadPolicy(cfgPath)
	if !ok {
		return 2
	}
	host := live.NewHost()
	if !cfg.Live.Enabled || host == nil {
		fmt.Fprintln(os.Stderr, "live: off - agent.yaml needs live.enabled, which only Windows has so far")
		return 2
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	got := make(chan live.Snapshot, 1)
	live.NewWatcher(&live.Reader{Config: cfg.Live, Host: host}, func(s live.Snapshot) error {
		cancel()
		got <- s
		return nil
	}).Watch(ctx, true)
	select {
	case s := <-got:
		enc := json.NewEncoder(out)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(s); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		return 0
	case <-time.After(live.WatchTime):
		fmt.Fprintln(os.Stderr, "live: nothing read in time")
		return 2
	}
}
