package hub

import (
	"encoding/json"
	"slices"
	"time"

	"github.com/psewar/vordr/internal/live"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/wire"
)

// The live view (ADR-0256) and control jobs (ADR-0257). A snapshot goes only to the clients that watch its host and is
// not kept. A control job is no run of the host: it takes no turn in the queue and leaves the last run, which says how
// the host's updates went, as it is.

// AdminTooManyWatches: the client watches maxWatches other hosts already.
const AdminTooManyWatches AdminCode = "too_many_watches"

const (
	maxWatches = 100 // an overview shows every host at once
	liveBuffer = maxWatches
	// controlTimeout: longer than the agent takes at most (controlTimeout there).
	controlTimeout = 8 * time.Minute
)

func (s *Server) watch(sess *haSession, node string, detail bool) AdminCode {
	if _, ok := s.approvedClient(sess); !ok {
		return AdminClientNotApproved
	}
	e, ok := s.Reg.Get(node)
	switch {
	case !ok:
		return AdminUnknownNode
	case e.State != wire.StateApproved:
		return AdminNotApproved
	case !e.Policy.Live:
		return AdminNotAllowed
	}
	s.mu.Lock()
	agent := s.sessions[node]
	s.mu.Unlock()
	if agent == nil {
		return AdminNotConnected
	}
	now := s.Now()
	sess.watchMu.Lock()
	for n, until := range sess.watches {
		if !now.Before(until) {
			delete(sess.watches, n)
		}
	}
	_, again := sess.watches[node]
	full := !again && len(sess.watches) >= maxWatches
	if !full {
		sess.watches[node] = now.Add(live.WatchTime)
	}
	sess.watchMu.Unlock()
	if full {
		return AdminTooManyWatches
	}
	if !again {
		s.Events.Log(node, "watch", map[string]any{"client": sess.name})
	}
	if agent.conn.Send(wire.Watch{T: wire.TWatch, Detail: detail}) != nil {
		return AdminSendFailed
	}
	return AdminOK
}

func (hs *haSession) watching(node string, now time.Time) bool {
	hs.watchMu.Lock()
	defer hs.watchMu.Unlock()
	until, ok := hs.watches[node]
	return ok && now.Before(until)
}

// takeLive passes a snapshot on; false: it is no live message.
func (s *Server) takeLive(sess *session, raw []byte) bool {
	e, ok := s.Reg.Get(sess.node)
	if !ok || e.State != wire.StateApproved {
		return true
	}
	var msg wire.Live
	bounds := newOutOfBounds()
	switch {
	case len(raw) > wire.MaxLive:
		bounds.refuse("live", dropTooLong)
	case json.Unmarshal(raw, &msg) != nil:
		return false
	default:
		bounds = boundLive(&msg.Snapshot)
	}
	s.logBounds(sess.node, e.Fingerprint, "live", bounds)
	if !bounds.taken() {
		return true
	}
	now := s.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, hs := range s.haSessions {
		if hs.watching(sess.node, now) {
			select {
			case hs.live <- wire.LiveView{T: wire.TLive, Node: sess.node, Live: msg.Snapshot}:
			default: // the client does not keep up; the next snapshot replaces this one
			}
		}
	}
	return true
}

func controlScope(c wire.Control) string {
	return live.Scope{Action: c.Action, Kind: c.Kind, Key: c.Key}.String()
}

// control sends a control job and answers the client once its result is there. A code other than ok: nothing was sent.
func (s *Server) control(sess *haSession, c wire.Control) AdminCode {
	scope := controlScope(c)
	fields := map[string]any{"client": sess.name, "scope": scope, "request_id": c.RequestID}
	refused := func(code AdminCode) AdminCode {
		fields["code"] = code
		s.Events.Log(c.Node, "control_refused", fields)
		return code
	}
	client, ok := s.approvedClient(sess)
	if !ok {
		return refused(AdminClientNotApproved)
	}
	if !RoleAllows(client.Role, protocol.VerbControl) {
		return refused(AdminRoleForbids)
	}
	agent, code := s.sendable(c.Node, protocol.VerbControl)
	if code != AdminOK {
		return refused(code)
	}
	job, ch, code := s.signAndSend(agent, c.Node, protocol.Job{ID: newJobID(), Verb: protocol.VerbControl, Scope: scope})
	if code != AdminOK {
		return refused(code)
	}
	fields["job_id"] = job.ID
	s.Events.Log(c.Node, "control", fields)
	s.spawn(func() {
		res := wire.ControlResult{T: wire.TControlResult, RequestID: c.RequestID}
		timeout := time.NewTimer(controlTimeout)
		defer timeout.Stop()
		select {
		case st, open := <-ch:
			res.Code, res.Detail = string(st.Code), st.Detail
			if !open {
				res.Code = string(AdminNotConnected) // the host went away before it said how it ended
			}
		case <-timeout.C:
			agent.mu.Lock()
			delete(agent.waiters, job.ID)
			agent.mu.Unlock()
			res.Code = string(AdminTimeout)
		case <-s.closed.Done():
			return
		}
		s.Events.Log(c.Node, "control_result", map[string]any{"client": sess.name, "scope": scope, "job_id": job.ID,
			"code": res.Code, "detail": res.Detail})
		_ = sess.conn.Send(res)
	})
	return AdminOK
}

func boundLive(s *live.Snapshot) *outOfBounds {
	o := newOutOfBounds()
	if s.CPU != nil && o.refuse("cpu", rangeBound(*s.CPU, 100)) {
		return o
	}
	if m := s.Memory; m != nil && (o.refuse("memory.total", readingBound(m.Total)) || o.refuse("memory.used", readingBound(m.Used))) {
		return o
	}
	kindBound := func(k live.Kind) string { return oneOf(k, live.Kinds) }
	if o.refuse("volumes", entriesBound(len(s.Volumes), live.MaxVolumes)) ||
		o.refuse("units", entriesBound(len(s.Units), live.MaxUnits)) ||
		o.refuse("kinds", listBound(s.Kinds, len(live.Kinds), kindBound)) ||
		o.refuse("unread", listBound(s.Unread, len(live.Kinds), kindBound)) {
		return o
	}
	for _, v := range s.Volumes {
		if o.refuse("volumes[].path", textBound(v.Path, live.MaxNameLen)) ||
			o.refuse("volumes[].size", readingBound(v.Size)) || o.refuse("volumes[].free", readingBound(v.Free)) {
			return o
		}
	}
	name := func(n string) string { return textBound(n, live.MaxNameLen) }
	for _, u := range s.Units {
		if o.refuse("units[].key", nameBound(u.Key, live.KeyLen, live.ValidKey)) ||
			o.refuse("units[].kind", kindBound(u.Kind)) ||
			o.refuse("units[].name", name(u.Name)) || o.refuse("units[].display", name(u.Display)) ||
			o.refuse("units[].state", oneOf(u.State, live.States)) || o.refuse("units[].start", oneOf(u.Start, live.Starts)) ||
			o.refuse("units[].uses", listBound(u.Uses, live.MaxUses, name)) ||
			o.refuse("units[].used_by", listBound(u.UsedBy, live.MaxUses, name)) {
			return o
		}
	}
	return o
}

func oneOf[T comparable](v T, known []T) string {
	if !slices.Contains(known, v) {
		return dropValue
	}
	return ""
}
