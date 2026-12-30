// Package freezetest imitates, for tests, the clocks of a process that stood still: a frozen AWS Lambda execution environment, a
// suspended virtual machine. Such a time cannot be made through the time package, which moves the wall clock and the monotonic clock
// together, so it is made in the value itself. It is for tests only.
package freezetest

import (
	"time"
	"unsafe"
)

// Frozen is what time.Now would read after t if the process then stood still for d, whole seconds: the wall clock is d later, and the
// monotonic clock has not moved. So Sub, Before and After between t and the result see no time at all, unless one of the two was
// stripped with Round(0). t must carry a monotonic reading, as a time.Now does; it panics when it does not, or when the layout of
// time.Time is no longer the one it knows.
func Frozen(t time.Time, d time.Duration) time.Time {
	f := t
	// time.Time begins with wall uint64: with its top bit set the value carries a monotonic reading, and bits 30 to 62 are the wall
	// clock's seconds.
	wall := (*uint64)(unsafe.Pointer(&f)) //nolint:gosec // G103: a test that needs a time no API can make
	if *wall>>63 == 0 || d < 0 {
		panic("freezetest: a time without a monotonic reading, or a freeze that goes back")
	}
	*wall += uint64(d/time.Second) << 30
	if f.Sub(t) != 0 || f.Round(0).Sub(t.Round(0)) != d.Truncate(time.Second) {
		panic("freezetest: the layout of time.Time is not the one this package knows")
	}
	return f
}
