//go:build !unix

package filerate

// No file sensor uses the limiter on this platform; nothing is known to be root's.
func dirRootOnly(string) bool  { return false }
func leafRootOnly(string) bool { return false }
