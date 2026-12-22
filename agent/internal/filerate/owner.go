package filerate

import (
	"path/filepath"
	"sync"
	"time"
)

// ownerCache remembers for a short while which folders only root can change, so a flood
// costs one check per folder and not one per change.
type ownerCache struct {
	mu   sync.Mutex
	dirs map[string]ownerEntry
	now  func() time.Time
}

type ownerEntry struct {
	root bool
	at   time.Time
}

const (
	ownerTTL     = 2 * time.Second
	ownerMaxDirs = 1024
)

func newOwnerCache() *ownerCache {
	return &ownerCache{dirs: map[string]ownerEntry{}, now: time.Now}
}

// rootOnly reports whether only root can change path: its folder and every folder above
// are root's (dirRootOnly), and so is the file, if it is still there. What cannot be read
// is not root's.
func (c *ownerCache) rootOnly(path string) bool {
	if !filepath.IsAbs(path) {
		return false
	}
	path = filepath.Clean(path)
	dir := filepath.Dir(path)
	now := c.now()
	c.mu.Lock()
	e, ok := c.dirs[dir]
	c.mu.Unlock()
	if !ok || now.Sub(e.at) >= ownerTTL {
		e = ownerEntry{root: dirRootOnly(dir), at: now}
		c.mu.Lock()
		if len(c.dirs) >= ownerMaxDirs {
			clear(c.dirs)
		}
		c.dirs[dir] = e
		c.mu.Unlock()
	}
	return e.root && leafRootOnly(path)
}
