// Package charts carries the chart of session, embedded so that its tests cannot pass on a stale render: the tests run
// `helm`, and Go's test cache keys on the files a test package reads, not on what a subprocess reads.
package charts

import "embed"

// Files is the chart as it is published, and the values of its test renders.
//
//go:embed all:session testdata
var Files embed.FS
