package ncmesh

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func lockFile(f *os.File) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{})
}

func syncDir(string) error { return nil }

func openNoFollow(path string, flags int) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	access, creation := uint32(windows.GENERIC_READ), uint32(windows.OPEN_EXISTING)
	var attrs *windows.SecurityAttributes
	if flags&os.O_CREATE != 0 {
		attrs, err = privateAttributes(false)
		if err != nil {
			return nil, err
		}
		access |= windows.GENERIC_WRITE
		creation = windows.OPEN_ALWAYS
		if flags&os.O_EXCL != 0 {
			creation = windows.CREATE_NEW
		}
	}
	h, err := windows.CreateFile(p, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, attrs, creation, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	var info windows.ByHandleFileInformation
	if err = windows.GetFileInformationByHandle(h, &info); err != nil || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		windows.CloseHandle(h)
		if err != nil {
			return nil, err
		}
		return nil, os.ErrInvalid
	}
	return os.NewFile(uintptr(h), path), nil
}

func publishNoReplace(from, to string, _ bool) error {
	oldPath, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	newPath, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	return windows.MoveFile(oldPath, newPath)
}

// Set a protected DACL before writing data, including in an external
// seed directory. Only mesh-owned directories are repaired on reopen.
func privateAttributes(directory bool) (*windows.SecurityAttributes, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	flags := ""
	if directory {
		flags = "OICI"
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;" + flags + ";FA;;;" + user.User.Sid.String() + ")(A;" + flags + ";FA;;;SY)")
	if err != nil {
		return nil, err
	}
	return &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}, nil
}

// SetSecurityInfo propagates to existing children, which can include a
// separately managed seed directory. Update only the validated handle.
var ntSetSecurityObject = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtSetSecurityObject")

func ensureDir(dir string, kind directoryKind) error {
	if err := os.MkdirAll(filepath.Dir(filepath.Clean(dir)), 0700); err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	attrs, err := privateAttributes(true)
	if err != nil {
		return err
	}
	if err = windows.CreateDirectory(p, attrs); err != nil && !os.IsExist(err) {
		return err
	}
	repair := err != nil && kind == ownedDir
	access := uint32(windows.FILE_READ_ATTRIBUTES)
	if repair {
		access |= windows.WRITE_DAC
	}
	h, err := windows.CreateFile(p, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return os.NewSyscallError("CreateFileW(directory)", err)
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return os.NewSyscallError("GetFileInformationByHandle", err)
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != windows.FILE_ATTRIBUTE_DIRECTORY {
		return os.ErrInvalid
	}
	if !repair {
		return nil
	}
	status, _, _ := ntSetSecurityObject.Call(uintptr(h), windows.DACL_SECURITY_INFORMATION,
		uintptr(unsafe.Pointer(attrs.SecurityDescriptor)))
	if int32(status) < 0 {
		return os.NewSyscallError("NtSetSecurityObject", windows.NTStatus(status).Errno())
	}
	return nil
}

func createPrivateTemp(dir string) (*os.File, error) {
	name := filepath.Join(dir, ".mesh-"+hex.EncodeToString(random(16))+".tmp")
	return openNoFollow(name, os.O_CREATE|os.O_EXCL|os.O_RDWR)
}

// Directories cannot be locked here, so clean up only clearly abandoned files.
func lockSeedDir(string, int) (unlock func(), locked bool) { return func() {}, false }

func removeStaleSeeds(dir string) {
	removeStaged(dir, func(name string) bool {
		if !stagedSeed.MatchString(name) {
			return false
		}
		info, err := os.Lstat(filepath.Join(dir, name))
		return err == nil && time.Since(info.ModTime()) > staleSeedAge()
	})
}
