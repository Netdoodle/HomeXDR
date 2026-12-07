package safefile

import (
	"errors"
	"fmt"
)

// ErrLink is wrapped by every LinkError, for errors.Is.
var ErrLink = errors.New("link not followed")

// LinkError reports a path that Open refused because it goes through a link that someone
// other than root (an administrator on Windows) could have put there.
type LinkError struct {
	Path string // the path asked for
	At   string // the link, or the hard-linked file
	Kind string // "symbolic link", "junction or symbolic link", "hard link"
}

func (e *LinkError) Error() string {
	return fmt.Sprintf("%s: not read: %s at %s, where users other than root or Administrators could have put it", e.Path, e.Kind, e.At)
}

// Unwrap makes errors.Is(err, ErrLink) true.
func (e *LinkError) Unwrap() error { return ErrLink }

// maxLinkHops bounds the symbolic links followed in one path, as the kernel does.
const maxLinkHops = 40
