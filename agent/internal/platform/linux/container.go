//go:build linux

package linux

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Netdoodle/homexdr/shared/event"
)

// Container attribution: which container a process runs in, from /proc/<pid>/cgroup,
// and that container's name and image, from the runtime. Every sensor's events pass
// through countingEmitter, which adds it, so process, file, network and DNS events all
// get it.

const (
	containerLookupTimeout = 300 * time.Millisecond // a socket lookup on the event path
	containerRetry         = 30 * time.Second       // before asking again about an unknown ID
	dockerDataRoot         = "/var/lib/docker"
)

// cgroupContainer finds a container ID in a /proc/<pid>/cgroup file. It returns "" for
// a process on the host. The outermost container wins, since that is the one the host's
// runtime knows by name.
func cgroupContainer(b []byte) (id, runtime string) {
	id, runtime, _, _ = cgroupContainerAt(b)
	return id, runtime
}

// cgroupContainerAt is cgroupContainer, also returning the line's controllers ("" on
// cgroup v2) and the cgroup that names the container, which readID checks.
func cgroupContainerAt(b []byte) (id, runtime, controllers, dir string) {
	for _, line := range bytes.Split(b, []byte{'\n'}) {
		// hierarchy-ID:controllers:path
		parts := bytes.SplitN(line, []byte{':'}, 3)
		if len(parts) != 3 {
			continue
		}
		path := string(parts[2])
		if id, runtime, dir = containerInPathAt(path); id != "" {
			return id, runtime, string(parts[1]), dir
		}
	}
	return "", "", "", ""
}

// containerInPath reads one cgroup path. Layouts:
//
//	/docker/<id>                                     Docker, cgroupfs driver
//	/system.slice/docker-<id>.scope                  Docker, systemd driver
//	/kubepods/.../cri-containerd-<id>.scope          containerd (CRI)
//	/kubepods/.../crio-<id>.scope                    CRI-O
//	/machine.slice/libpod-<id>.scope                 Podman
//	/kubepods/burstable/pod<uid>/<id>                Kubernetes, cgroupfs driver
//	/lxc.payload.<name>, /lxc/<name>                 LXC (the name is the ID)
func containerInPath(path string) (id, runtime string) {
	id, runtime, _ = containerInPathAt(path)
	return id, runtime
}

// containerInPathAt is containerInPath, also returning the cgroup path down to the
// segment that names the container.
func containerInPathAt(path string) (id, runtime, dir string) {
	segs := strings.Split(path, "/")
	upTo := func(i int) string { return strings.Join(segs[:i+1], "/") }
	for i, seg := range segs {
		switch {
		case strings.HasPrefix(seg, "lxc.payload."):
			if n := strings.TrimPrefix(seg, "lxc.payload."); n != "" {
				return n, "lxc", upTo(i)
			}
		case seg == "lxc" && i+1 < len(segs) && segs[i+1] != "":
			return segs[i+1], "lxc", upTo(i + 1)
		}
		s := strings.TrimSuffix(seg, ".scope")
		for _, p := range []struct{ prefix, runtime string }{
			{"docker-", "docker"}, {"cri-containerd-", "containerd"}, {"crio-", "cri-o"}, {"libpod-", "podman"},
		} {
			if rest, ok := strings.CutPrefix(s, p.prefix); ok && isContainerID(rest) {
				return rest, p.runtime, upTo(i)
			}
		}
		if isContainerID(seg) {
			rt := ""
			if i > 0 {
				switch segs[i-1] {
				case "docker":
					rt = "docker"
				case "libpod_parent":
					rt = "podman"
				}
			}
			if rt == "" && strings.Contains(path, "kubepods") {
				rt = "containerd"
			}
			return seg, rt, upTo(i)
		}
	}
	return "", "", ""
}

// isContainerID reports a full 64-character lowercase hex ID.
func isContainerID(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// splitImage splits an image reference into name and tag. A digest is dropped, and a
// registry port ("host:5000/app") is not mistaken for a tag.
func splitImage(ref string) (name, tag string) {
	ref, _, _ = strings.Cut(ref, "@")
	name, tag = ref, "latest"
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		name, tag = ref[:i], ref[i+1:]
	}
	return name, tag
}

// dockerInspect is the part of Docker's container JSON we use. config.v2.json on disk and
// GET /containers/<id>/json share it.
type dockerInspect struct {
	Name   string `json:"Name"`
	Config struct {
		Image string `json:"Image"`
	} `json:"Config"`
}

func parseDockerInspect(b []byte) (name, image string, ok bool) {
	var d dockerInspect
	if json.Unmarshal(b, &d) != nil || (d.Name == "" && d.Config.Image == "") {
		return "", "", false
	}
	return strings.TrimPrefix(d.Name, "/"), d.Config.Image, true
}

type containerMeta struct {
	c        *event.Container
	complete bool // name and image known; otherwise asked again after containerRetry
	at       time.Time
}

// containerResolver maps processes to containers, with caches so /proc and the runtime
// are read once per process and once per container.
type containerResolver struct {
	procRoot string // "/proc"
	dataRoot string // Docker's data root, for config.v2.json
	socket   string
	byEntity *lru[string, string] // process entity -> container ID ("" on the host)
	meta     *lru[string, containerMeta]
	now      func() time.Time

	// cgroupDir maps a cgroup (controllers, path) to its folder in the cgroup file
	// system, and dirOwner returns a folder's owner. Fields for tests.
	cgroupDir func(controllers, path string) (string, bool)
	dirOwner  func(dir string) (uid uint32, ok bool)
	trusted   *lru[string, bool] // cgroup folder -> runtime-owned

	rootOnce sync.Once
	client   *http.Client

	mountsOnce sync.Once
	mounts     []cgroupMount
}

func newContainerResolver(procRoot, dataRoot, socket string) *containerResolver {
	r := &containerResolver{
		procRoot: procRoot, dataRoot: dataRoot, socket: socket,
		byEntity: newLRU[string, string](16384),
		meta:     newLRU[string, containerMeta](1024),
		trusted:  newLRU[string, bool](1024),
		now:      time.Now,
		dirOwner: lstatOwner,
	}
	r.cgroupDir = r.mountedCgroupDir
	r.client = &http.Client{
		Timeout: containerLookupTimeout,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", r.socket)
		}},
	}
	return r
}

var containers = newContainerResolver("/proc", dockerDataRoot, dockerSocket)

// readID reads a process's container ID from /proc. ok is false when the process has
// gone, which is different from a process on the host ("" and true). A cgroup named
// like a container counts only when root owns it and every cgroup above it: with
// cgroup delegation (systemd user sessions) a user can make "docker-<id>.scope" or
// "lxc.payload.<name>" in their own subtree and move their processes there.
func (r *containerResolver) readID(pid int64) (id, runtime string, ok bool) {
	b, err := os.ReadFile(filepath.Join(r.procRoot, strconv.FormatInt(pid, 10), "cgroup"))
	if err != nil {
		return "", "", false
	}
	id, runtime, ctrl, dir := cgroupContainerAt(b)
	if id != "" && !r.runtimeOwned(ctrl, dir) {
		return "", "", true
	}
	return id, runtime, true
}

// runtimeOwned reports whether the cgroup folder of a container, and every folder above
// it, belongs to root: made by the container runtime or systemd, not by a user.
func (r *containerResolver) runtimeOwned(controllers, path string) bool {
	full, ok := r.cgroupDir(controllers, path)
	if !ok {
		return false
	}
	if v, ok := r.trusted.get(full); ok {
		return v
	}
	root, _ := r.cgroupDir(controllers, "/")
	v := true
	for d := full; ; d = filepath.Dir(d) {
		if uid, ok := r.dirOwner(d); !ok || uid != 0 {
			v = false
			break
		}
		if d == root || d == filepath.Dir(d) {
			break
		}
	}
	r.trusted.put(full, v)
	return v
}

// lstatOwner returns the owner of a folder, not following links.
func lstatOwner(dir string) (uint32, bool) {
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() {
		return 0, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}

// cgroupMount is a mounted cgroup hierarchy, from /proc/self/mountinfo.
type cgroupMount struct {
	v2          bool
	controllers map[string]bool // v1: the controllers (and name=...) it holds
	root        string          // the hierarchy path mounted (field 4), "/" on the host
	point       string          // where
}

// parseCgroupMounts reads the cgroup mounts from mountinfo.
func parseCgroupMounts(b []byte) []cgroupMount {
	var out []cgroupMount
	for _, line := range strings.Split(string(b), "\n") {
		// id parent major:minor root mountpoint options [optional...] - fstype source superoptions
		pre, post, ok := strings.Cut(line, " - ")
		if !ok {
			continue
		}
		f, g := strings.Fields(pre), strings.Fields(post)
		if len(f) < 5 || len(g) < 1 {
			continue
		}
		m := cgroupMount{root: unescapeMount(f[3]), point: unescapeMount(f[4])}
		switch g[0] {
		case "cgroup2":
			m.v2 = true
		case "cgroup":
			m.controllers = map[string]bool{}
			if len(g) >= 3 {
				for _, o := range strings.Split(g[2], ",") {
					m.controllers[o] = true
				}
			}
		default:
			continue
		}
		out = append(out, m)
	}
	return out
}

// unescapeMount undoes mountinfo's octal escapes (\040 for a space).
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				sb.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		sb.WriteByte(s[i])
	}
	return sb.String()
}

// mountedCgroupDir finds the folder of a cgroup in the mounted hierarchies.
func (r *containerResolver) mountedCgroupDir(controllers, path string) (string, bool) {
	r.mountsOnce.Do(func() {
		b, err := os.ReadFile(filepath.Join(r.procRoot, "self", "mountinfo"))
		if err == nil {
			r.mounts = parseCgroupMounts(b)
		}
	})
	return cgroupDirIn(r.mounts, controllers, path)
}

func cgroupDirIn(mounts []cgroupMount, controllers, path string) (string, bool) {
	for _, m := range mounts {
		if controllers == "" {
			if !m.v2 {
				continue
			}
		} else {
			if m.v2 {
				continue
			}
			all := true
			for _, c := range strings.Split(controllers, ",") {
				all = all && m.controllers[c]
			}
			if !all {
				continue
			}
		}
		rel := path
		if m.root != "/" {
			var ok bool
			if rel, ok = strings.CutPrefix(path, m.root); !ok || (rel != "" && rel[0] != '/') {
				continue
			}
		}
		return filepath.Join(m.point, rel), true
	}
	return "", false
}

// remember records the container of a process seen at exec time, so later events about
// it (a file it wrote just before exiting) find it without /proc.
func (r *containerResolver) remember(entity string, pid int64) {
	if entity == "" || pid <= 0 {
		return
	}
	if _, ok := r.byEntity.get(entity); ok {
		return
	}
	if id, rt, ok := r.readID(pid); ok {
		r.byEntity.put(entity, id)
		if id != "" {
			r.ensureMeta(id, rt)
		}
	}
}

// forProcess returns the container of an event's process, or nil on the host.
func (r *containerResolver) forProcess(p *event.Process) *event.Container {
	if p == nil || p.PID <= 0 {
		return nil
	}
	id, known := "", false
	if p.EntityID != "" {
		id, known = r.byEntity.get(p.EntityID)
	}
	rt := ""
	if !known {
		var ok bool
		id, rt, ok = r.readID(p.PID)
		if !ok && p.Parent != nil && p.Parent.PID > 0 {
			// Gone already: a process starts in its parent's container.
			if p.Parent.EntityID != "" {
				id, ok = r.byEntity.get(p.Parent.EntityID)
			}
			if !ok {
				id, rt, ok = r.readID(p.Parent.PID)
			}
		}
		if !ok {
			return nil
		}
		if p.EntityID != "" {
			r.byEntity.put(p.EntityID, id)
		}
	}
	if id == "" {
		return nil
	}
	return r.ensureMeta(id, rt).copy()
}

func (m containerMeta) copy() *event.Container {
	c := *m.c
	if m.c.Image != nil {
		img := *m.c.Image
		c.Image = &img
	}
	return &c
}

// ensureMeta returns what is known about a container, asking the runtime when it is new.
func (r *containerResolver) ensureMeta(id, runtime string) containerMeta {
	if m, ok := r.meta.get(id); ok && (m.complete || r.now().Sub(m.at) < containerRetry) {
		return m
	}
	m := containerMeta{c: &event.Container{ID: id, Runtime: runtime}, at: r.now()}
	switch runtime {
	case "lxc":
		m.c.Name, m.complete = id, true
	case "docker", "":
		if name, image, ok := r.docker(id); ok {
			m.c.Runtime = "docker"
			m.c.Name = name
			if image != "" {
				n, t := splitImage(image)
				m.c.Image = &event.ContainerImage{Name: n, Tag: t}
			}
			m.complete = true
		}
	}
	r.meta.put(id, m)
	return m
}

// docker reads a container's name and image: from its config file on disk (fast, no
// socket), else from the API with a short timeout.
func (r *containerResolver) docker(id string) (name, image string, ok bool) {
	if b, err := os.ReadFile(filepath.Join(r.root(), "containers", id, "config.v2.json")); err == nil {
		if name, image, ok = parseDockerInspect(b); ok {
			return name, image, true
		}
	}
	b := r.get("/containers/" + id + "/json")
	if b == nil {
		return "", "", false
	}
	return parseDockerInspect(b)
}

// root is Docker's data root. When the default holds no containers, Docker is asked once
// where it keeps them (data-root can be moved).
func (r *containerResolver) root() string {
	r.rootOnce.Do(func() {
		if _, err := os.Stat(filepath.Join(r.dataRoot, "containers")); err == nil {
			return
		}
		var info struct {
			DockerRootDir string `json:"DockerRootDir"`
		}
		if b := r.get("/info"); b != nil && json.Unmarshal(b, &info) == nil && info.DockerRootDir != "" {
			r.dataRoot = info.DockerRootDir
		}
	})
	return r.dataRoot
}

func (r *containerResolver) get(path string) []byte {
	if _, err := os.Stat(r.socket); err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), containerLookupTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	if err != nil {
		return nil
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil
	}
	return b
}
