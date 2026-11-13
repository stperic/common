package atomicfile

import (
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// replaceFile keeps open snapshot handles attached to the old file, while new
// opens see the replacement. MoveFileEx refuses an open destination even when
// its readers share delete access. Unsupported filesystems refuse this operation
// without deleting the old destination or downgrading the snapshot guarantee.
func replaceFile(from, to string) error {
	source, err := snapshotWindowsPath(from)
	if err != nil {
		return &os.LinkError{Op: "rename", Old: from, New: to, Err: err}
	}
	p, err := windows.UTF16PtrFromString(source)
	if err != nil {
		return &os.LinkError{Op: "rename", Old: from, New: to, Err: err}
	}
	h, err := windows.CreateFile(p, windows.DELETE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return &os.LinkError{Op: "rename", Old: from, New: to, Err: err}
	}
	defer func() { _ = windows.CloseHandle(h) }()
	target, err := snapshotWindowsPath(to)
	if err != nil {
		return &os.LinkError{Op: "rename", Old: from, New: to, Err: err}
	}
	name, err := windows.UTF16FromString(target)
	if err != nil {
		return &os.LinkError{Op: "rename", Old: from, New: to, Err: err}
	}
	// FILE_RENAME_INFO has a variable-length UTF-16 tail. Go's native Handle
	// alignment gives the Windows ABI layout on both 32-bit and 64-bit builds.
	type renameInfo struct {
		Flags          uint32
		RootDirectory  windows.Handle
		FileNameLength uint32
		FileName       [1]uint16
	}
	buffer := make([]byte, int(unsafe.Offsetof(renameInfo{}.FileName))+2*len(name))
	info := (*renameInfo)(unsafe.Pointer(&buffer[0]))
	info.Flags = windows.FILE_RENAME_REPLACE_IF_EXISTS | windows.FILE_RENAME_POSIX_SEMANTICS
	info.FileNameLength = uint32(2 * (len(name) - 1))
	copy(unsafe.Slice(&info.FileName[0], len(name)), name)
	if err := windows.SetFileInformationByHandle(h, windows.FileRenameInfoEx, &buffer[0], uint32(len(buffer))); err != nil {
		return &os.LinkError{Op: "rename", Old: from, New: to, Err: err}
	}
	return nil
}
