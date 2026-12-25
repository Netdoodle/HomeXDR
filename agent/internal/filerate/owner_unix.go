//go:build unix

package filerate

import (
	"errors"
	"io/fs"
	"os"
	"strings"
	"syscall"
)

// dirRootOnly reports whether only root can add, remove or replace things in dir: it and
// every folder above it are real folders (no links) owned by root that neither a group
// nor others can write. A sticky world-writable folder on the way (/tmp) is fine when
// what is in it on the way is root's, since nobody else can then rename or remove that.
// A folder that is gone counts as the one it was in.
func dirRootOnly(dir string) bool {
	sticky, ok := false, true
	check := func(p string) (more bool) {
		fi, err := os.Lstat(p)
		if err != nil {
			ok = errors.Is(err, fs.ErrNotExist) && !sticky && p != "/"
			return false
		}
		st, isUnix := fi.Sys().(*syscall.Stat_t)
		if !isUnix || !fi.IsDir() || st.Uid != 0 {
			ok = false
			return false
		}
		sticky = false
		if fi.Mode().Perm()&0o022 != 0 {
			if fi.Mode()&os.ModeSticky == 0 {
				ok = false
				return false
			}
			sticky = true
		}
		return true
	}
	if !check("/") {
		return false
	}
	for i := 1; i <= len(dir); i++ {
		if (i == len(dir) && !strings.HasSuffix(dir, "/")) || (i < len(dir) && dir[i] == '/') {
			if !check(dir[:i]) {
				return ok
			}
		}
	}
	return ok && !sticky
}

// leafRootOnly reports whether a file in a folder only root can change is root's too. One
// that is gone was removed by root.
func leafRootOnly(path string) bool {
	fi, err := os.Lstat(path)
	if err != nil {
		return errors.Is(err, fs.ErrNotExist)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && (fi.Mode()&os.ModeSymlink != 0 || fi.Mode().Perm()&0o022 == 0)
}
