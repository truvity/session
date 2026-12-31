package main

import (
	"io/fs"
	"log/slog"
	"math"
	"os"
	"path"
	"runtime/debug"
	"strconv"
	"strings"
)

// The memory limit of Go's runtime. Without one the heap grows to about twice what is live, and on a machine with many processors a
// busy `serve` can pass the limit of its container, where the kernel stops it. So when GOMEMLIMIT is not set, `serve` sets the
// limit of Go to three quarters of the memory limit of its cgroup. The rest is for what the limit of Go does not cover, and for
// another process in the same container, such as `session data-keys rotate`.

// hostFiles is the file system the cgroup files are read from. A test replaces it.
var hostFiles = os.DirFS("/")

// noCgroupLimit is from where on a figure is no limit: cgroup v1 writes a figure near 2^63 for "unlimited".
const noCgroupLimit = 1 << 50

// setMemoryLimit sets Go's memory limit from the cgroup's, unless GOMEMLIMIT is given, and writes one line that says what holds.
func setMemoryLimit() {
	if v := os.Getenv("GOMEMLIMIT"); v != "" {
		// The runtime has read it: it wins, whatever it says.
		slog.Info("memory limit of Go", "source", "GOMEMLIMIT", "GOMEMLIMIT", v, "bytes", debug.SetMemoryLimit(-1))
		return
	}
	limit, file := cgroupMemoryLimit(hostFiles)
	if file == "" {
		slog.Info("memory limit of Go not changed", "source", "no memory limit of a cgroup was found")
		return
	}
	n := limit / 4 * 3
	debug.SetMemoryLimit(n)
	slog.Info("memory limit of Go", "source", "/"+file, "bytes", n, "cgroup_bytes", limit)
}

// cgroupMemoryLimit is the memory limit of this process's cgroup and the file that says it: of version 2, else of version 1. Of the
// cgroup and its parents the smallest limit counts. file is "" when none is found: no file, "max", a figure that cannot be read.
// The hierarchies are looked for where they are mounted by convention, under /sys/fs/cgroup.
func cgroupMemoryLimit(files fs.FS) (limit int64, file string) {
	// A line of /proc/self/cgroup is <id>:<controllers>:<path>; version 2 has the id 0 and names no controller. Without the file
	// the root of each mount is read, which in a container is the container's own cgroup.
	v2, v1 := "/", "/"
	b, _ := fs.ReadFile(files, "proc/self/cgroup")
	for line := range strings.Lines(string(b)) {
		f := strings.SplitN(strings.TrimSuffix(line, "\n"), ":", 3)
		switch {
		case len(f) != 3:
		case f[0] == "0" && f[1] == "":
			v2 = f[2]
		case strings.Contains(","+f[1]+",", ",memory,"):
			v1 = f[2]
		}
	}
	if limit, file = smallestLimit(files, "sys/fs/cgroup", v2, "memory.max"); file != "" {
		return limit, file
	}
	return smallestLimit(files, "sys/fs/cgroup/memory", v1, "memory.limit_in_bytes")
}

// smallestLimit reads the file name in the cgroup group under mount and in every directory above it up to mount. A directory that
// is not there is passed over: a container without its own cgroup namespace sees its cgroup at mount, not at the host's path.
func smallestLimit(files fs.FS, mount, group, name string) (limit int64, file string) {
	limit = math.MaxInt64
	for dir := path.Clean("/" + group); ; dir = path.Dir(dir) {
		p := path.Join(mount, dir, name)
		if b, err := fs.ReadFile(files, p); err == nil {
			n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
			if err == nil && n > 0 && n < noCgroupLimit && n < limit {
				limit, file = n, p
			}
		}
		if dir == "/" {
			return limit, file
		}
	}
}
