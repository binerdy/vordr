package hub

import (
	"fmt"
	"slices"
	"testing"

	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/source"
	"github.com/psewar/vordr/internal/wire"
)

// Installed copies with the newest version beside them (ADR-0235): the view names them beside the counts, at most
// MaxOlderBeside, and they are no pending update, so they neither turn the install button on nor raise a problem.
func TestOlderCopiesAreShownAndNotPending(t *testing.T) {
	f := windowsFixture(t)
	older := func(n int) wire.Report {
		src := source.Report{Source: "winget", State: protocol.SourceUpToDate, CheckedAt: f.now}
		for i := range n {
			src.OlderBeside = append(src.OlderBeside, source.OlderVersion{Name: fmt.Sprintf("Example.App%d", i), Version: "4.1.0",
				Newest: "4.1.1"})
		}
		return wire.Report{T: wire.TReport, CheckedAt: f.now, Sources: []source.Report{src}}
	}
	_ = f.srv.Reg.SetReport("pc", older(1))
	v := f.view(t, "pc", f.now)
	if want := []wire.OlderVersionView{{Name: "Example.App0", Version: "4.1.0", Newest: "4.1.1"}}; !slices.Equal(v.OlderBeside, want) {
		t.Fatalf("older copies: %+v", v.OlderBeside)
	}
	if *v.Pending != 0 || *v.Installable != 0 || v.KeptBack != nil || v.Problem != nil {
		t.Fatalf("pending %d installable %d kept back %v problem %+v", *v.Pending, *v.Installable, v.KeptBack, v.Problem)
	}
	if late := f.view(t, "pc", f.now.Add(f.srv.Limits.StaleAfter*2)); late.Problem != nil &&
		slices.Contains(late.Problem.Reasons, ReasonStale) {
		t.Fatalf("an older copy makes the host stale: %+v", late.Problem)
	}
	_ = f.srv.Reg.SetReport("pc", older(wire.MaxOlderBeside+1))
	if v := f.view(t, "pc", f.now); len(v.OlderBeside) != wire.MaxOlderBeside {
		t.Fatalf("%d older copies in the view", len(v.OlderBeside))
	}
	_ = f.srv.Reg.SetReport("pc", older(0))
	if v := f.view(t, "pc", f.now); v.OlderBeside != nil {
		t.Fatalf("none: %+v", v.OlderBeside)
	}
}
