package main

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"os"
	"runtime/debug"
	"strings"
	"testing"
	"testing/fstest"

	"atoom.id/common/harden"
)

// TestMain shows every test no cgroup files, so that a test that runs `serve` does not read the host's and leave a memory limit
// behind for the tests after it. A test of the limit gives its own files.
func TestMain(m *testing.M) {
	hostFiles = fstest.MapFS{}
	os.Exit(m.Run())
}

// cgroupFiles are files that stand in for /proc/self/cgroup and the cgroup file systems, as path and content.
func cgroupFiles(t *testing.T, files map[string]string) {
	t.Helper()
	m := fstest.MapFS{}
	for name, text := range files {
		m[name] = &fstest.MapFile{Data: []byte(text)}
	}
	prev := hostFiles
	hostFiles = m
	t.Cleanup(func() { hostFiles = prev })
}

// keepMemoryLimit gives the test process its memory limit back when the test ends.
func keepMemoryLimit(t *testing.T) {
	t.Helper()
	prev := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(prev) })
}

func TestCgroupMemoryLimit(t *testing.T) {
	const (
		own    = "proc/self/cgroup"
		v2     = "sys/fs/cgroup/memory.max"
		v1     = "sys/fs/cgroup/memory/memory.limit_in_bytes"
		m512   = "536870912\n"
		nested = "0::/a.slice/b.service\n"
	)
	for name, c := range map[string]struct {
		files map[string]string
		limit int64
		file  string
	}{
		"v2, a container":     {map[string]string{own: "0::/\n", v2: m512}, 512 << 20, v2},
		"no /proc file":       {map[string]string{v2: m512}, 512 << 20, v2},
		"no file":             {map[string]string{own: "0::/\n"}, 0, ""},
		"nothing at all":      {nil, 0, ""},
		"max":                 {map[string]string{own: "0::/\n", v2: "max\n"}, 0, ""},
		"garbage":             {map[string]string{own: "garbage\n", v2: "lots\n"}, 0, ""},
		"empty":               {map[string]string{v2: ""}, 0, ""},
		"zero":                {map[string]string{v2: "0\n"}, 0, ""},
		"negative":            {map[string]string{v2: "-1\n"}, 0, ""},
		"too large to read":   {map[string]string{v2: "99999999999999999999\n"}, 0, ""},
		"unreadable":          {map[string]string{v2 + "/it-is-a-directory": ""}, 0, ""},
		"v1":                  {map[string]string{own: "9:memory:/\n1:name=systemd:/\n", v1: m512}, 512 << 20, v1},
		"v1 unlimited":        {map[string]string{own: "9:memory:/\n", v1: "9223372036854771712\n"}, 0, ""},
		"hybrid: v2 says not": {map[string]string{own: "9:cpu,memory:/c\n0::/c\n", "sys/fs/cgroup/memory/c/memory.limit_in_bytes": m512}, 512 << 20, "sys/fs/cgroup/memory/c/memory.limit_in_bytes"},
		"nested, its own":     {map[string]string{own: nested, "sys/fs/cgroup/a.slice/b.service/memory.max": m512, "sys/fs/cgroup/a.slice/memory.max": "max\n"}, 512 << 20, "sys/fs/cgroup/a.slice/b.service/memory.max"},
		"a smaller parent":    {map[string]string{own: nested, "sys/fs/cgroup/a.slice/b.service/memory.max": m512, "sys/fs/cgroup/a.slice/memory.max": "268435456\n", v2: "1073741824\n"}, 256 << 20, "sys/fs/cgroup/a.slice/memory.max"},
		"a host's path":       {map[string]string{own: "0::/kubepods/pod1/c1\n", v2: m512}, 512 << 20, v2},
	} {
		t.Run(name, func(t *testing.T) {
			cgroupFiles(t, c.files)
			limit, file := cgroupMemoryLimit(hostFiles)
			if file != c.file || (file != "" && limit != c.limit) {
				t.Fatalf("%d %q, want %d %q", limit, file, c.limit, c.file)
			}
		})
	}
}

func TestSetMemoryLimit(t *testing.T) {
	const untouched = int64(math.MaxInt64)
	limited := map[string]string{"sys/fs/cgroup/memory.max": "536870912\n"}
	for name, c := range map[string]struct {
		env   string
		files map[string]string
		want  int64
		line  string
	}{
		"a limit":            {"", limited, 384 << 20, `"source":"/sys/fs/cgroup/memory.max","bytes":402653184`},
		"no limit":           {"", nil, untouched, `"source":"no memory limit of a cgroup was found"`},
		"GOMEMLIMIT":         {"100MiB", limited, untouched, `"source":"GOMEMLIMIT","GOMEMLIMIT":"100MiB"`},
		"GOMEMLIMIT is off":  {"off", limited, untouched, `"source":"GOMEMLIMIT","GOMEMLIMIT":"off"`},
		"GOMEMLIMIT is none": {"", limited, 384 << 20, `"bytes":402653184`},
	} {
		t.Run(name, func(t *testing.T) {
			// The runtime reads GOMEMLIMIT once, at the start: what it would have set is not set here, so any change is ours.
			keepMemoryLimit(t)
			debug.SetMemoryLimit(untouched)
			t.Setenv("GOMEMLIMIT", c.env)
			cgroupFiles(t, c.files)
			logs := &lockedBuffer{}
			logTo(t, slog.NewJSONHandler(logs, nil))
			setMemoryLimit()
			if got := debug.SetMemoryLimit(-1); got != c.want {
				t.Errorf("the limit is %d, want %d", got, c.want)
			}
			if out := logs.String(); strings.Count(out, "\n") != 1 || !strings.Contains(out, c.line) {
				t.Errorf("the log is %q, want one line with %s", out, c.line)
			}
		})
	}
}

// The wiring: `serve` itself has set the limit by the time it builds the app.
func TestServeSetsTheMemoryLimit(t *testing.T) {
	keepMemoryLimit(t)
	debug.SetMemoryLimit(math.MaxInt64)
	t.Setenv("GOMEMLIMIT", "")
	cgroupFiles(t, map[string]string{"sys/fs/cgroup/memory.max": "536870912\n"})
	_, _ = stubHarden(t, func() (harden.Report, error) { return harden.Report{MemoryPath: harden.MemoryMlocked}, nil })
	built := errors.New("built")
	var atBuild int64
	buildApp = func(context.Context, serveFlags, bool) (*app, error) {
		atBuild = debug.SetMemoryLimit(-1)
		return nil, built
	}
	if err := serve(serveFlagsOK(t.TempDir())); !errors.Is(err, built) {
		t.Fatalf("serve = %v, want it to reach the build", err)
	}
	if atBuild != 384<<20 {
		t.Fatalf("the limit at the build is %d, want %d", atBuild, 384<<20)
	}
}
