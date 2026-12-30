package sites

import (
	"slices"
	"sync/atomic"
	"time"

	"github.com/truvity/session/core"
)

// The kinds of a refusal to open a signing pair, the words of the log line about it.
const (
	OpenInvalidCiphertext = "invalid_ciphertext"
	OpenAccessDenied      = "access_denied"
	OpenRefused           = "refused"
)

var openKinds = [...]string{OpenInvalidCiphertext, OpenAccessDenied, OpenRefused}

// ringNumbers are the numbers of one signing ring of pairs (decision 0071). A site that is not served keeps them: a ring that does not
// open is one of the reasons for that.
type ringNumbers struct {
	purpose string
	// lastEnd is when the last generation of the ring ends, in Unix seconds; 0 while the ring has none.
	lastEnd atomic.Int64
	refused [len(openKinds)]atomic.Int64
}

// Rings names the site's rings of wrapped pairs by purpose, before any of them is opened. Nil does nothing.
func (s *Site) Rings(purposes ...string) {
	if s == nil {
		return
	}
	s.rings = nil
	for _, p := range purposes {
		s.rings = append(s.rings, &ringNumbers{purpose: p})
	}
}

func (s *Site) ring(purpose string) *ringNumbers {
	if s == nil {
		return nil
	}
	i := slices.IndexFunc(s.rings, func(r *ringNumbers) bool { return r.purpose == purpose })
	if i < 0 {
		return nil
	}
	return s.rings[i]
}

// LastGenerationEnds says when the last generation of a ring ends; the zero time is a ring without one. A purpose that is not one of
// Rings is ignored.
func (s *Site) LastGenerationEnds(purpose string, at time.Time) {
	r := s.ring(purpose)
	switch {
	case r == nil:
	case at.IsZero():
		r.lastEnd.Store(0)
	default:
		r.lastEnd.Store(at.Unix())
	}
}

// OpenRefused counts a pair of a ring that the root refused to open. A purpose that is not one of Rings is ignored.
func (s *Site) OpenRefused(purpose, kind string) {
	r := s.ring(purpose)
	if r == nil {
		return
	}
	i := slices.Index(openKinds[:], kind)
	if i < 0 {
		i = len(openKinds) - 1
	}
	r.refused[i].Add(1)
}

func (s *Site) ringSamples(yield func(core.Sample)) {
	for _, r := range s.rings {
		labels := []core.Label{{Name: "site", Value: s.Name}, {Name: "purpose", Value: r.purpose}}
		yield(core.Sample{Name: "session_ring_last_generation_end_timestamp_seconds", Labels: labels, Value: r.lastEnd.Load()})
		for i, kind := range openKinds {
			yield(core.Sample{Name: "session_pair_open_refused_total", Labels: append(slices.Clone(labels), core.Label{Name: "kind", Value: kind}),
				Value: r.refused[i].Load()})
		}
	}
}
