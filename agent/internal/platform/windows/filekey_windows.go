//go:build windows

package windows

import (
	"encoding/binary"
	"errors"
	"os"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// fileKey identifies file content cheaply for the hash and version caches: the file's
// identity (volume and file ID, so a replaced file is a new key), size, last write time,
// change time and USN. The writer of a file can set its last write time and, through
// FILE_BASIC_INFO, its change time too; the USN (the file's last update sequence number
// in the volume's change journal, 0 when the journal is off) is set by the file system
// on every change. Files that anyone but administrators may write are not cached at all
// (see openFileKey), so the times only have to resist an administrator's mistakes.
type fileKey struct {
	vol   uint64
	id    [16]byte
	size  int64
	mtime int64
	ctime int64
	usn   int64
}

// fileBasicInfo is FILE_BASIC_INFO.
type fileBasicInfo struct {
	CreationTime   int64
	LastAccessTime int64
	LastWriteTime  int64
	ChangeTime     int64
	FileAttributes uint32
	_              uint32
}

// fileIDInfo is FILE_ID_INFO (128-bit file IDs, which ReFS needs).
type fileIDInfo struct {
	VolumeSerialNumber uint64
	FileID             [16]byte
}

const fsctlReadFileUSNData = 0x000900eb // FSCTL_READ_FILE_USN_DATA

// keyInfo is what openFileKey learns about an open file.
type keyInfo struct {
	key   fileKey
	dir   bool
	size  int64
	cache bool // only SYSTEM, Administrators or TrustedInstaller can change the file
}

// fileKeyOf reads the cache key of an open handle (opened with at least
// FILE_READ_ATTRIBUTES and READ_CONTROL) and whether its details may be cached.
func fileKeyOf(h windows.Handle) (keyInfo, error) {
	var ki keyInfo
	var bi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &bi); err != nil {
		return ki, err
	}
	ki.dir = bi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	ki.size = int64(bi.FileSizeHigh)<<32 | int64(bi.FileSizeLow)
	ki.key.size = ki.size
	var basic fileBasicInfo
	if err := windows.GetFileInformationByHandleEx(h, windows.FileBasicInfo,
		(*byte)(unsafe.Pointer(&basic)), uint32(unsafe.Sizeof(basic))); err != nil {
		return ki, err
	}
	ki.key.mtime, ki.key.ctime = basic.LastWriteTime, basic.ChangeTime
	var id fileIDInfo
	if err := windows.GetFileInformationByHandleEx(h, windows.FileIdInfo,
		(*byte)(unsafe.Pointer(&id)), uint32(unsafe.Sizeof(id))); err == nil {
		ki.key.vol, ki.key.id = id.VolumeSerialNumber, id.FileID
	} else {
		ki.key.vol = uint64(bi.VolumeSerialNumber)
		binary.LittleEndian.PutUint32(ki.key.id[0:], bi.FileIndexLow)
		binary.LittleEndian.PutUint32(ki.key.id[4:], bi.FileIndexHigh)
	}
	ki.key.usn = fileUSN(h)
	var sec pathSec
	if readSecurity(h, &sec) == nil {
		ki.cache = onlyAdminsWrite(sec)
	}
	return ki, nil
}

// fileUSN returns the USN of the file's last change, or 0.
func fileUSN(h windows.Handle) int64 {
	var buf [512]byte
	var n uint32
	if err := windows.DeviceIoControl(h, fsctlReadFileUSNData, nil, 0, &buf[0], uint32(len(buf)), &n, nil); err != nil || n < 8 {
		return 0
	}
	// USN_RECORD_V2: Usn at offset 24 (64-bit file references); V3: offset 40 (128-bit).
	off := 24
	if binary.LittleEndian.Uint16(buf[4:]) == 3 {
		off = 40
	}
	if int(n) < off+8 {
		return 0
	}
	return int64(binary.LittleEndian.Uint64(buf[off:]))
}

// openFileKey opens a local file for its key only (no read access to the content).
func openFileKey(path string) (keyInfo, error) {
	h, ki, err := openNoFollow(path, windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL, windows.FILE_FLAG_BACKUP_SEMANTICS)
	if err != nil {
		return keyInfo{}, err
	}
	windows.CloseHandle(h)
	return ki, nil
}

// openExecutable opens a program for reading and takes its cache key from the same handle,
// so the key, a hash and a version resource read from f are all of one file. The caller
// closes f.
func openExecutable(path string) (*os.File, keyInfo, error) {
	h, ki, err := openNoFollow(path, windows.GENERIC_READ, 0)
	if err != nil {
		return nil, keyInfo{}, err
	}
	return os.NewFile(uintptr(h), path), ki, nil
}

var (
	errIsLink   = errors.New("the path is a link, not a program")
	errReplaced = errors.New("the file was replaced while it was opened")
)

// openNoFollow opens path without following it when it is a symbolic link or junction
// (the kernel reports programs by their real path, so a link there was put in place
// since), and returns the key of what was opened. All sharing is allowed, so the open
// handle does not keep anyone from writing, renaming or deleting the file.
//
// Other reparse points are ordinary files that a file system filter fills in (compressed
// system files, deduplicated files, cloud placeholders). Without following, their raw
// content would be read, so those are opened a second time the normal way and must still
// be the same file.
func openNoFollow(path string, access, flags uint32) (windows.Handle, keyInfo, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, keyInfo{}, err
	}
	open := func(flags uint32) (windows.Handle, keyInfo, error) {
		h, err := windows.CreateFile(p, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
			windows.OPEN_EXISTING, flags, 0)
		if err != nil {
			return 0, keyInfo{}, err
		}
		ki, err := fileKeyOf(h)
		if err != nil {
			windows.CloseHandle(h)
			return 0, keyInfo{}, err
		}
		return h, ki, nil
	}
	h, ki, err := open(flags | windows.FILE_FLAG_OPEN_REPARSE_POINT)
	if err != nil {
		return 0, keyInfo{}, err
	}
	reparse, link, err := reparseKind(h)
	if err == nil && !reparse {
		return h, ki, nil
	}
	defer windows.CloseHandle(h)
	if err != nil {
		return 0, keyInfo{}, err
	}
	if link {
		return 0, keyInfo{}, errIsLink
	}
	h2, ki2, err := open(flags)
	if err != nil {
		return 0, keyInfo{}, err
	}
	if ki2.key.vol != ki.key.vol || ki2.key.id != ki.key.id {
		windows.CloseHandle(h2)
		return 0, keyInfo{}, errReplaced
	}
	return h2, ki2, nil
}

// reparseKind reports whether an open file is a reparse point, and whether it is one that
// stands for another path (bit 29 of the tag: symbolic links, junctions, mount points).
func reparseKind(h windows.Handle) (reparse, link bool, err error) {
	var info struct{ FileAttributes, ReparseTag uint32 } // FILE_ATTRIBUTE_TAG_INFO
	if err := windows.GetFileInformationByHandleEx(h, windows.FileAttributeTagInfo,
		(*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return false, false, err
	}
	reparse = info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
	return reparse, reparse && info.ReparseTag&0x20000000 != 0, nil
}

// driveIsRemote reports whether a drive letter is mapped to a network share, cached for
// a short while (GetDriveType reads the drive's mapping, not the share).
var driveIsRemote = func() func(letter byte) bool {
	type entry struct {
		remote bool
		at     time.Time
	}
	var mu sync.Mutex
	cache := map[byte]entry{}
	return func(letter byte) bool {
		mu.Lock()
		defer mu.Unlock()
		if e, ok := cache[letter]; ok && time.Since(e.at) < 30*time.Second {
			return e.remote
		}
		root, _ := windows.UTF16PtrFromString(string(letter) + `:\`)
		remote := windows.GetDriveType(root) == windows.DRIVE_REMOTE
		cache[letter] = entry{remote, time.Now()}
		return remote
	}
}()

// onNetwork reports whether path is on a network share.
func onNetwork(path string) bool { return isNetworkPath(path, driveIsRemote) }
