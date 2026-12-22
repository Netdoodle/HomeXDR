//go:build unix

package safefile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// DirTrusted reports a directory only root can change: owned by root, not writable by
// others, and writable by its group only when that group is root. A link in such a
// directory was put there by root. It is a variable so tests, which do not run as root,
// can stand in for it.
var DirTrusted = func(st *unix.Stat_t) bool {
	if st.Uid != 0 || st.Mode&0o002 != 0 {
		return false
	}
	return st.Mode&0o020 == 0 || st.Gid == 0
}

// RootWrites is DirTrusted without the exception for the root group: owned by root and not
// writable by any group or by others. It is a variable for the same reason.
var RootWrites = func(st *unix.Stat_t) bool { return st.Uid == 0 && st.Mode&0o022 == 0 }

// Open opens a regular file for reading, resolving the path one component at a time
// without letting the kernel follow links. A symbolic link is followed only when the
// directory it sits in is one only root can change (DirTrusted), and a file with more
// than one hard link is refused in a directory others can write: there, a user could
// point the path at a file they cannot read themselves. Those refusals are *LinkError
// (errors.Is(err, ErrLink)). Anything but a regular file is an error too, and opening
// never blocks on a FIFO.
//
// Unlike a check followed by os.Open, nothing can be swapped in between: every step
// opens relative to the directory the previous step opened.
func Open(path string) (*os.File, error) {
	fd, _, err := open(path, DirTrusted)
	if err != nil {
		return nil, err
	}
	_ = unix.SetNonblock(fd, false) // a regular file: reads behave as with os.Open
	return os.NewFile(uintptr(fd), path), nil
}

// RootOwned reports a regular file only root can change: owned by root, not writable by
// others (by its group only when that is root), in directories that are all DirTrusted,
// and reached through links only root could have made. Programs and scripts that pass
// are ones an unprivileged user can neither write nor imitate.
func RootOwned(path string) bool {
	return onlyRoot(path, DirTrusted)
}

// RootOnly is RootOwned with the stricter RootWrites for the file and every directory: no
// member of any group can write them either.
func RootOnly(path string) bool { return onlyRoot(path, RootWrites) }

func onlyRoot(path string, trusted func(*unix.Stat_t) bool) bool {
	fd, sys, err := open(path, trusted)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	return sys && unix.Fstat(fd, &st) == nil && trusted(&st)
}

// open is Open, returning the descriptor and whether every directory on the way was
// trusted.
func open(path string, trusted func(*unix.Stat_t) bool) (int, bool, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return -1, false, err
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, false, &os.PathError{Op: "open", Path: path, Err: err}
	}
	at := "/"
	rest := splitPath(abs)
	hops := 0
	sys := true
	var parent unix.Stat_t
	for len(rest) > 0 {
		name := rest[0]
		rest = rest[1:]
		if err := unix.Fstat(fd, &parent); err != nil {
			unix.Close(fd)
			return -1, false, &os.PathError{Op: "stat", Path: at, Err: err}
		}
		sys = sys && trusted(&parent)
		last := len(rest) == 0
		flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC
		if last {
			flags |= unix.O_NONBLOCK
		} else {
			flags |= unix.O_DIRECTORY
		}
		nfd, err := unix.Openat(fd, name, flags, 0)
		if err != nil {
			var lst unix.Stat_t
			if unix.Fstatat(fd, name, &lst, unix.AT_SYMLINK_NOFOLLOW) != nil || lst.Mode&unix.S_IFMT != unix.S_IFLNK {
				unix.Close(fd)
				return -1, false, &os.PathError{Op: "open", Path: path, Err: err}
			}
			link := filepath.Join(at, name)
			if !DirTrusted(&parent) {
				unix.Close(fd)
				return -1, false, &LinkError{Path: path, At: link, Kind: "symbolic link"}
			}
			if hops++; hops > maxLinkHops {
				unix.Close(fd)
				return -1, false, &os.PathError{Op: "open", Path: path, Err: unix.ELOOP}
			}
			target, err := readlinkat(fd, name)
			if err != nil {
				unix.Close(fd)
				return -1, false, &os.PathError{Op: "readlink", Path: link, Err: err}
			}
			if filepath.IsAbs(target) {
				unix.Close(fd)
				if fd, err = unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0); err != nil {
					return -1, false, &os.PathError{Op: "open", Path: path, Err: err}
				}
				at = "/"
			}
			rest = append(splitPath(target), rest...)
			continue
		}
		unix.Close(fd)
		fd = nfd
		at = filepath.Join(at, name)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return -1, false, &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		unix.Close(fd)
		return -1, false, fmt.Errorf("%s: not a regular file", path)
	}
	if st.Nlink > 1 && !DirTrusted(&parent) {
		unix.Close(fd)
		return -1, false, &LinkError{Path: path, At: at, Kind: "hard link"}
	}
	return fd, sys, nil
}

// splitPath returns the components of p, without empty ones and ".".
func splitPath(p string) []string {
	var out []string
	for _, c := range strings.Split(p, "/") {
		if c != "" && c != "." {
			out = append(out, c)
		}
	}
	return out
}

func readlinkat(dirfd int, name string) (string, error) {
	for size := 256; size <= 1<<16; size *= 4 {
		buf := make([]byte, size)
		n, err := unix.Readlinkat(dirfd, name, buf)
		if err != nil {
			return "", err
		}
		if n < size {
			return string(buf[:n]), nil
		}
	}
	return "", errors.New("link target too long")
}
