//! Protect new state at creation and restore the DACL of mesh-owned directories.
use std::ffi::{CStr, CString};
use std::fs::{self, File};
use std::io;
use std::mem::MaybeUninit;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::null_mut;
use windows_sys::Wdk::Storage::FileSystem::NtSetSecurityObject;
use windows_sys::Win32::{
    Foundation::{
        GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree, RtlNtStatusToDosError,
    },
    Security::{
        Authorization::{
            ConvertSidToStringSidA, ConvertStringSecurityDescriptorToSecurityDescriptorA,
            SDDL_REVISION_1,
        },
        DACL_SECURITY_INFORMATION, GetTokenInformation, SECURITY_ATTRIBUTES, SECURITY_MAX_SID_SIZE,
        TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    Storage::FileSystem::{
        CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
        MoveFileW, OPEN_ALWAYS, WRITE_DAC,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

fn current_sid() -> io::Result<String> {
    #[repr(C)]
    struct UserBuffer {
        user: TOKEN_USER,
        sid: [u8; SECURITY_MAX_SID_SIZE as usize],
    }
    let mut buffer = MaybeUninit::<UserBuffer>::uninit();
    let mut token = null_mut();
    let mut size = 0;
    let mut sid = null_mut();
    // SAFETY: the aligned buffer holds TOKEN_USER and the largest Windows SID.
    // The returned SID points into that buffer until it is converted to text.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = OwnedHandle::from_raw_handle(token);
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size_of::<UserBuffer>() as u32,
            &mut size,
        ) == 0
            || ConvertSidToStringSidA((*buffer.as_ptr()).user.User.Sid, &mut sid) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let name = CStr::from_ptr(sid.cast()).to_string_lossy().into_owned();
        LocalFree(sid.cast());
        Ok(name)
    }
}

struct Private(SECURITY_ATTRIBUTES);
impl Private {
    fn new(directory: bool) -> io::Result<Self> {
        let sid = current_sid()?;
        let flags = if directory { "OICI" } else { "" };
        // Protect against inherited grants. Allow the process user and SYSTEM.
        let sddl = CString::new(format!("D:P(A;{flags};FA;;;{sid})(A;{flags};FA;;;SY)"))?;
        let mut attrs = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            ..Default::default()
        };
        // SAFETY: the input is terminated and the output lives until Drop.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorA(
                sddl.as_ptr().cast(),
                SDDL_REVISION_1,
                &mut attrs.lpSecurityDescriptor,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(attrs))
    }

    fn apply_to(&self, dir: &File) -> io::Result<()> {
        // SetSecurityInfo also changes ACLs of existing children. Apply only
        // the protected DACL of this directory, preserving external seed stores.
        // SAFETY: the checked handle and descriptor remain valid for the call.
        let status = unsafe {
            NtSetSecurityObject(
                dir.as_raw_handle(),
                DACL_SECURITY_INFORMATION,
                self.0.lpSecurityDescriptor,
            )
        };
        if status < 0 {
            // SAFETY: the input is the NTSTATUS returned above.
            let code = unsafe { RtlNtStatusToDosError(status) };
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        Ok(())
    }
}
impl Drop for Private {
    fn drop(&mut self) {
        // SAFETY: Windows allocated this descriptor with LocalAlloc.
        unsafe {
            LocalFree(self.0.lpSecurityDescriptor);
        }
    }
}

fn wide(path: &Path) -> io::Result<Vec<u16>> {
    let mut name: Vec<_> = path.as_os_str().encode_wide().collect();
    if name.contains(&0) {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    name.push(0);
    Ok(name)
}

pub(super) enum Directory {
    Owned,
    External,
}

pub(super) fn ensure_dir(path: &Path, kind: Directory) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let attrs = Private::new(true)?;
    let name = wide(path)?;
    // SAFETY: name and the security descriptor remain live through creation.
    let created = unsafe { CreateDirectoryW(name.as_ptr(), &attrs.0) } != 0;
    if !created {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::AlreadyExists {
            return Err(err);
        }
    }
    let repair = !created && matches!(kind, Directory::Owned);
    let access = FILE_READ_ATTRIBUTES | if repair { WRITE_DAC } else { 0 };
    let dir = fs::OpenOptions::new()
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .access_mode(access)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(path)?;
    let meta = dir.metadata()?;
    super::reject_reparse_point(&meta)?;
    if !meta.is_dir() {
        return Err(io::Error::from(io::ErrorKind::NotADirectory));
    }
    if repair {
        attrs.apply_to(&dir)?;
    }
    Ok(())
}

pub(super) fn create_file(path: &Path, lock: bool) -> io::Result<File> {
    let attrs = Private::new(false)?;
    let name = wide(path)?;
    // SAFETY: the path and descriptor outlive the call. Only a valid,
    // newly owned handle is transferred to File.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &attrs.0,
            if lock { OPEN_ALWAYS } else { CREATE_NEW },
            FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_handle(handle) })
}

pub(super) fn publish(tmp: &Path, path: &Path) -> io::Result<()> {
    let (from, to) = (wide(tmp)?, wide(path)?);
    // SAFETY: both paths are terminated and live through the call.
    // The staging file is in the same directory. Never replace a winner.
    if unsafe { MoveFileW(from.as_ptr(), to.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
