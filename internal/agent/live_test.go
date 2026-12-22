package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/psewar/vordr/internal/live"
	"github.com/psewar/vordr/internal/policy"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/wire"
)

type fakeLiveHost struct{ did []string }

func (*fakeLiveHost) CPU() (uint64, uint64, bool) { return 1, 2, true }
func (*fakeLiveHost) Memory() (live.Memory, bool) { return live.Memory{}, true }
func (*fakeLiveHost) Volumes() []live.Volume      { return nil }
func (*fakeLiveHost) HasWebServer() bool          { return false }
func (*fakeLiveHost) Services() ([]live.Service, error) {
	return []live.Service{{Name: "Shop", State: live.StateRunning}}, nil
}
func (*fakeLiveHost) ServiceStart(string) (live.Start, bool)        { return live.StartAuto, false }
func (*fakeLiveHost) AppPools(context.Context) ([]live.Unit, error) { return nil, nil }
func (*fakeLiveHost) Sites(context.Context) ([]live.Unit, error)    { return nil, nil }
func (f *fakeLiveHost) Do(_ context.Context, a live.Action, k live.Kind, n string) error {
	f.did = append(f.did, fmt.Sprint(a, " ", k, " ", n))
	return nil
}

func TestControlJob(t *testing.T) {
	c, out := investigateClient(t, nil)
	job := protocol.Job{ID: "j1", Verb: protocol.VerbControl,
		Scope: live.Scope{Action: live.ActionStop, Kind: live.KindService, Key: live.Key(live.KindService, "Shop")}.String()}
	host := &fakeLiveHost{}
	for name, cfg := range map[string]live.Config{"off": {}, "shown only": {Enabled: true, Services: []string{"Shop"}}} {
		c.Live = NewLive(policy.Config{Live: cfg}, host)
		if slices.Contains(c.Verbs(), protocol.VerbControl) {
			t.Errorf("%s: announced", name)
		}
		c.controlJob(job, out.send)
		if st := out.final(); st.Code != protocol.CodeRejectedNotAllowed || len(host.did) > 0 {
			t.Errorf("%s: %+v %v", name, st, host.did)
		}
	}
	c.Live = NewLive(policy.Config{Live: live.Config{Enabled: true, Control: true, Services: []string{"Shop"}}}, host)
	if !slices.Contains(c.Verbs(), protocol.VerbControl) {
		t.Error("not announced")
	}
	c.controlJob(job, out.send)
	if st := out.final(); st.Code != protocol.CodeOK || !slices.Equal(host.did, []string{"stop service Shop"}) {
		t.Errorf("%+v %v", st, host.did)
	}
}

func TestSummaryNamesLive(t *testing.T) {
	on := policy.Config{Live: live.Config{Enabled: true}}
	if Summary(on).Live || !Summary(on, wire.FeatureLive).Live || Summary(policy.Config{}, wire.FeatureLive).Live {
		t.Error("live belongs into the hello only with live.enabled and a hub that takes it")
	}
}

func TestLiveMessageFits(t *testing.T) {
	name := strings.Repeat("n", live.MaxNameLen)
	msg := liveMessage(live.Snapshot{Units: slices.Repeat([]live.Unit{{Name: name, Display: name}}, live.MaxUnits)})
	if raw, _ := json.Marshal(msg); len(raw) > wire.MaxLive || len(msg.Units) == 0 || !msg.Cut {
		t.Errorf("%d bytes, %d units, cut %v", len(raw), len(msg.Units), msg.Cut)
	}
	if msg := liveMessage(live.Snapshot{Units: []live.Unit{{Name: "a"}}}); msg.Cut || len(msg.Units) != 1 {
		t.Errorf("%+v", msg)
	}
}
