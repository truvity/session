// Package charts carries the charts of session, embedded so that their tests cannot pass on a stale render: the tests run
// `helm`, and Go's test cache keys on the files a test package reads, not on what a subprocess reads.
package charts

import "embed"

// Files is the charts as they are published, and the values of their test renders.
//
//go:embed all:session all:session-infra testdata
var Files embed.FS
