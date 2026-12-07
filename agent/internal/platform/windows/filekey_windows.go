//go:build windows

package windows

import (
	"encoding/binary"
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
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return keyInfo{}, err
	}
	h, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return keyInfo{}, err
	}
	defer windows.CloseHandle(h)
	return fileKeyOf(h)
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
