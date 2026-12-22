package live

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/psewar/vordr/internal/protocol"
)

// Service is a background service as the system lists it.
type Service struct {
	Name, Display string
	State         State
}

// Host is what one system answers. Each call reads the state of the moment.
type Host interface {
	// CPU: the time all processors spent working and the time altogether, both counted since the system started.
	CPU() (busy, total uint64, ok bool)
	Memory() (Memory, bool)
	Volumes() []Volume
	Services() ([]Service, error)
	// ServiceStart: whether a service starts by itself; protected: it belongs to the system or is this agent.
	ServiceStart(name string) (start Start, protected bool)
	// HasWebServer: application pools and websites can be read here.
	HasWebServer() bool
	AppPools(ctx context.Context) ([]Unit, error)
	Sites(ctx context.Context) ([]Unit, error)
	// Do carries an action out on the unit this name has and returns once the unit is in the state it leads to. The name
	// comes from the lists above, never from a job.
	Do(ctx context.Context, action Action, kind Kind, name string) error
}

// Reader reads the units agent.yaml names.
type Reader struct {
	Config Config
	Host   Host
}

// Units are the named units, what could not be read, and whether there are more than MaxUnits.
func (r *Reader) Units(ctx context.Context) (units []Unit, unread []Kind, cut bool) {
	units = []Unit{}
	for _, k := range r.Kinds() {
		found, err := r.read(ctx, k)
		if err != nil {
			unread = append(unread, k)
			continue
		}
		slices.SortFunc(found, func(a, b Unit) int { return cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
		units = append(units, found...)
	}
	if !slices.Contains(unread, KindAppPool) && !slices.Contains(unread, KindSite) {
		linkSites(units)
	}
	if len(units) > MaxUnits {
		units, cut = units[:MaxUnits], true
	}
	return units, unread, cut
}

// Kinds are those agent.yaml names units of and the host has.
func (r *Reader) Kinds() []Kind {
	out := []Kind{}
	for _, k := range Kinds {
		if len(r.Config.patterns(k)) > 0 && (k == KindService || r.Host.HasWebServer()) {
			out = append(out, k)
		}
	}
	return out
}

func (r *Reader) read(ctx context.Context, k Kind) ([]Unit, error) {
	var found []Unit
	var err error
	switch k {
	case KindService:
		return r.services()
	case KindAppPool:
		found, err = r.Host.AppPools(ctx)
	case KindSite:
		found, err = r.Host.Sites(ctx)
	}
	if err != nil {
		return nil, err
	}
	var out []Unit
	for _, u := range found {
		if validName(u.Name) && r.Config.names(k, u.Name, "") {
			u.Key, u.Kind, u.Control = Key(k, u.Name), k, r.Config.Control && !r.Config.protects(u.Name, "")
			out = append(out, u)
		}
	}
	return out, nil
}

func (r *Reader) services() ([]Unit, error) {
	all, err := r.Host.Services()
	if err != nil {
		return nil, err
	}
	var out []Unit
	for _, s := range all {
		if !validName(s.Name) || !r.Config.names(KindService, s.Name, s.Display) {
			continue
		}
		start, protected := r.Host.ServiceStart(s.Name)
		u := Unit{Key: Key(KindService, s.Name), Kind: KindService, Name: s.Name, State: s.State, Start: start,
			Control: r.Config.Control && !protected && !r.Config.protects(s.Name, s.Display)}
		if s.Display != s.Name && validName(s.Display) {
			u.Display = s.Display
		}
		out = append(out, u)
	}
	return out, nil
}

// validName: the hub refuses a whole snapshot for one name out of its bound.
func validName(s string) bool { return s != "" && len(s) <= MaxNameLen && protocol.PlainText(s) }

// linkSites tells each application pool which of the websites use it.
func linkSites(units []Unit) {
	for i := range units {
		if units[i].Kind != KindAppPool {
			continue
		}
		for _, s := range units {
			if s.Kind == KindSite && len(units[i].UsedBy) < MaxUses &&
				slices.ContainsFunc(s.Uses, func(p string) bool { return strings.EqualFold(p, units[i].Name) }) {
				units[i].UsedBy = append(units[i].UsedBy, s.Name)
			}
		}
	}
}
