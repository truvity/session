package sites

import (
	"errors"
	"testing"
	"time"

	"github.com/truvity/session/core"
)

// A site that is not served shows its rings: a pair that does not open can be the reason. Every series is there from the start, and what
// is not on the lists makes no series.
func TestASiteThatIsNotServedShowsItsRings(t *testing.T) {
	s := &Site{Name: "docs", Err: errors.New("not served")}
	table, err := New([]*Site{s}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	series := func() map[string]int64 {
		out := map[string]int64{}
		table.Samples(func(m core.Sample) {
			switch m.Name {
			case "session_ring_last_generation_end_timestamp_seconds":
				out[m.Labels[1].Value] = m.Value
			case "session_pair_open_refused_total":
				out[m.Labels[1].Value+"/"+m.Labels[2].Value] = m.Value
			}
		})
		return out
	}
	s.Rings("identity-header")
	if got := series(); len(got) != 4 || got["identity-header"] != 0 {
		t.Fatalf("at the start: %v", got)
	}
	s.LastGenerationEnds("identity-header", time.Unix(86_400, 0))
	s.OpenRefused("identity-header", OpenAccessDenied)
	s.OpenRefused("identity-header", "a word of somebody")
	s.OpenRefused("wrapping-docs", OpenAccessDenied)
	s.LastGenerationEnds("wrapping-docs", time.Unix(1, 0))
	got := series()
	if len(got) != 4 || got["identity-header"] != 86_400 || got["identity-header/access_denied"] != 1 || got["identity-header/refused"] != 1 ||
		got["identity-header/invalid_ciphertext"] != 0 {
		t.Fatalf("after: %v", got)
	}
	s.LastGenerationEnds("identity-header", time.Time{})
	if got := series(); got["identity-header"] != 0 {
		t.Fatalf("a ring without a generation: %v", got)
	}
	// `session ring` has no site to tell.
	var none *Site
	none.Rings("identity-header")
	none.OpenRefused("identity-header", OpenRefused)
	none.LastGenerationEnds("identity-header", time.Now())
}
