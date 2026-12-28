//! Windows Service Control Manager (SCM) integration for `ncmesh-vpnd-win`.
//!
//! Handles `install`, `uninstall`, and `service` mode (registering with SCM via
//! `StartServiceCtrlDispatcherW` / `RegisterServiceCtrlHandlerExW` and translating
//! `SERVICE_CONTROL_STOP`, `SERVICE_CONTROL_SHUTDOWN`, and `SERVICE_CONTROL_POWEREVENT`
//! into clean async shutdown & `notify_wake()` notifications).

#[cfg(not(windows))]
use crate::settings::WindowsVpnSettings;

/// Builds the SCM binary command line for `CreateServiceW`.
pub fn format_service_command_line(
    exe_path: &str,
    adapter: &str,
    state_dir: &str,
    pipe_name: &str,
    wintun_dll: Option<&str>,
) -> String {
    let mut cmd = format!(
        "\"{exe_path}\" service --adapter \"{adapter}\" --state-dir \"{state_dir}\" --pipe \"{pipe_name}\""
    );
    if let Some(dll) = wintun_dll {
        cmd.push_str(&format!(" --wintun-dll \"{dll}\""));
    }
    cmd
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::sync::{Mutex, OnceLock};

    use tokio::sync::{mpsc, watch};
    use windows_sys::Win32::Foundation::{ERROR_CALL_NOT_IMPLEMENTED, NO_ERROR};
    use windows_sys::Win32::System::Services::{
        ChangeServiceConfig2W, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
        OpenSCManagerW, OpenServiceW, RegisterServiceCtrlHandlerExW, SC_HANDLE,
        SC_MANAGER_ALL_ACCESS, SC_MANAGER_CREATE_SERVICE, SERVICE_ACCEPT_POWEREVENT,
        SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS, SERVICE_AUTO_START,
        SERVICE_CONFIG_DESCRIPTION, SERVICE_CONTROL_POWEREVENT, SERVICE_CONTROL_SHUTDOWN,
        SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL, SERVICE_RUNNING,
        SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING,
        SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
        StartServiceCtrlDispatcherW,
    };

    use crate::settings::WindowsVpnSettings;

    const PBT_APMRESUMEAUTOMATIC: u32 = 0x0012;
    const PBT_APMRESUMESUSPEND: u32 = 0x0007;

    fn to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    struct ScHandleGuard(SC_HANDLE);
    impl Drop for ScHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseServiceHandle(self.0);
                }
            }
        }
    }

    /// Registers `NcmeshVpnd` as an automatic LocalSystem Windows Service.
    pub fn install_service(
        binary_cmd_line: &str,
        settings: &WindowsVpnSettings,
    ) -> Result<(), String> {
        let scm = unsafe {
            OpenSCManagerW(
                std::ptr::null(),
                std::ptr::null(),
                SC_MANAGER_CREATE_SERVICE,
            )
        };
        if scm.is_null() {
            return Err(format!(
                "OpenSCManagerW failed (run as Administrator): {}",
                std::io::Error::last_os_error()
            ));
        }
        let _scm_guard = ScHandleGuard(scm);

        let name_w = to_wide_nul(settings.service().service_name());
        let display_w = to_wide_nul(settings.service().display_name());
        let bin_w = to_wide_nul(binary_cmd_line);
        // Depend on NSI + Dhcp + Dnscache so networking & DNS policy are ready at boot.
        let deps_w: Vec<u16> = "nsi\0Dnscache\0\0".encode_utf16().collect();

        let svc = unsafe {
            CreateServiceW(
                scm,
                name_w.as_ptr(),
                display_w.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                bin_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                deps_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        if svc.is_null() {
            return Err(format!(
                "CreateServiceW('{}') failed: {}",
                settings.service().service_name(),
                std::io::Error::last_os_error()
            ));
        }
        let _svc_guard = ScHandleGuard(svc);

        let mut desc_w = to_wide_nul(settings.service().description());
        let desc = SERVICE_DESCRIPTIONW {
            lpDescription: desc_w.as_mut_ptr(),
        };
        let _ = unsafe {
            ChangeServiceConfig2W(
                svc,
                SERVICE_CONFIG_DESCRIPTION,
                (&desc as *const SERVICE_DESCRIPTIONW).cast(),
            )
        };
        Ok(())
    }

    /// Stops (if running) and deletes `NcmeshVpnd` from the Windows Service Control Manager.
    pub fn uninstall_service(settings: &WindowsVpnSettings) -> Result<(), String> {
        let scm =
            unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS) };
        if scm.is_null() {
            return Err(format!(
                "OpenSCManagerW failed (run as Administrator): {}",
                std::io::Error::last_os_error()
            ));
        }
        let _scm_guard = ScHandleGuard(scm);

        let name_w = to_wide_nul(settings.service().service_name());
        let svc = unsafe { OpenServiceW(scm, name_w.as_ptr(), SERVICE_ALL_ACCESS) };
        if svc.is_null() {
            return Err(format!(
                "OpenServiceW('{}') failed: {}",
                settings.service().service_name(),
                std::io::Error::last_os_error()
            ));
        }
        let _svc_guard = ScHandleGuard(svc);

        let mut status = SERVICE_STATUS::default();
        let _ = unsafe { ControlService(svc, SERVICE_CONTROL_STOP, &mut status) };

        if unsafe { DeleteService(svc) } == 0 {
            return Err(format!(
                "DeleteService('{}') failed: {}",
                settings.service().service_name(),
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    type ServiceRunner =
        Box<dyn FnOnce(watch::Receiver<bool>, mpsc::Receiver<()>) -> Result<(), String> + Send>;

    struct ScmRuntime {
        service_name: String,
        runner: Option<ServiceRunner>,
        status_handle: SERVICE_STATUS_HANDLE,
        shutdown_tx: Option<watch::Sender<bool>>,
        wake_tx: Option<mpsc::Sender<()>>,
        outcome: Result<(), String>,
    }

    // SAFETY: Only accessed behind `Mutex` on SCM callback / service main threads.
    unsafe impl Send for ScmRuntime {}

    static SCM_STATE: OnceLock<Mutex<ScmRuntime>> = OnceLock::new();

    fn set_status(handle: SERVICE_STATUS_HANDLE, state: u32, controls: u32, exit_code: u32) {
        if handle.is_null() {
            return;
        }
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: controls,
            dwWin32ExitCode: exit_code,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: 5_000,
        };
        unsafe {
            SetServiceStatus(handle, &status);
        }
    }

    unsafe extern "system" fn service_ctrl_handler(
        control: u32,
        event_type: u32,
        _event_data: *mut c_void,
        _context: *mut c_void,
    ) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                if let Some(lock) = SCM_STATE.get()
                    && let Ok(guard) = lock.lock()
                {
                    set_status(guard.status_handle, SERVICE_STOP_PENDING, 0, 0);
                    if let Some(ref tx) = guard.shutdown_tx {
                        let _ = tx.send(true);
                    }
                }
                NO_ERROR
            }
            SERVICE_CONTROL_POWEREVENT => {
                if matches!(event_type, PBT_APMRESUMEAUTOMATIC | PBT_APMRESUMESUSPEND)
                    && let Some(lock) = SCM_STATE.get()
                    && let Ok(guard) = lock.lock()
                    && let Some(ref tx) = guard.wake_tx
                {
                    let _ = tx.try_send(());
                }
                NO_ERROR
            }
            _ => ERROR_CALL_NOT_IMPLEMENTED,
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let Some(lock) = SCM_STATE.get() else {
            return;
        };
        let (service_name, runner) = {
            let mut guard = match lock.lock() {
                Ok(g) => g,
                Err(_) => return,
            };
            (guard.service_name.clone(), guard.runner.take())
        };

        let name_w = to_wide_nul(&service_name);
        let status_handle = unsafe {
            RegisterServiceCtrlHandlerExW(
                name_w.as_ptr(),
                Some(service_ctrl_handler),
                std::ptr::null(),
            )
        };
        if status_handle.is_null() {
            return;
        }

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (wake_tx, wake_rx) = mpsc::channel(4);

        if let Ok(mut guard) = lock.lock() {
            guard.status_handle = status_handle;
            guard.shutdown_tx = Some(shutdown_tx);
            guard.wake_tx = Some(wake_tx);
        }

        set_status(status_handle, SERVICE_START_PENDING, 0, 0);
        let controls = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_POWEREVENT;
        set_status(status_handle, SERVICE_RUNNING, controls, 0);

        let result = match runner {
            Some(f) => f(shutdown_rx, wake_rx),
            None => Err("service runner missing".to_string()),
        };

        let exit_code = if result.is_ok() { 0 } else { 1 };
        if let Ok(mut guard) = lock.lock() {
            guard.outcome = result;
        }
        set_status(status_handle, SERVICE_STOPPED, 0, exit_code);
    }

    /// Runs `runner` inside the Windows Service Control Manager dispatcher loop.
    pub fn run_as_service<F>(settings: &WindowsVpnSettings, runner: F) -> Result<(), String>
    where
        F: FnOnce(watch::Receiver<bool>, mpsc::Receiver<()>) -> Result<(), String> + Send + 'static,
    {
        let service_name = settings.service().service_name().to_string();
        let state = ScmRuntime {
            service_name: service_name.clone(),
            runner: Some(Box::new(runner)),
            status_handle: std::ptr::null_mut(),
            shutdown_tx: None,
            wake_tx: None,
            outcome: Ok(()),
        };
        SCM_STATE
            .set(Mutex::new(state))
            .map_err(|_| "SCM service dispatcher already initialized".to_string())?;

        let mut name_w = to_wide_nul(&service_name);
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: name_w.as_mut_ptr(),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: std::ptr::null_mut(),
                lpServiceProc: None,
            },
        ];

        if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
            return Err(format!(
                "StartServiceCtrlDispatcherW failed (use `ncmesh-vpnd-win run` for console mode): {}",
                std::io::Error::last_os_error()
            ));
        }

        if let Some(lock) = SCM_STATE.get()
            && let Ok(guard) = lock.lock()
        {
            return guard.outcome.clone();
        }
        Ok(())
    }
}

#[cfg(windows)]
pub use imp::{install_service, run_as_service, uninstall_service};

#[cfg(not(windows))]
pub fn install_service(
    _binary_cmd_line: &str,
    _settings: &WindowsVpnSettings,
) -> Result<(), String> {
    Err("Windows SCM service installation requires target_os = \"windows\"".to_string())
}

#[cfg(not(windows))]
pub fn uninstall_service(_settings: &WindowsVpnSettings) -> Result<(), String> {
    Err("Windows SCM service removal requires target_os = \"windows\"".to_string())
}

#[cfg(not(windows))]
pub fn run_as_service<F>(_settings: &WindowsVpnSettings, _runner: F) -> Result<(), String>
where
    F: FnOnce(
            tokio::sync::watch::Receiver<bool>,
            tokio::sync::mpsc::Receiver<()>,
        ) -> Result<(), String>
        + Send
        + 'static,
{
    Err("Windows SCM service mode requires target_os = \"windows\"".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_command_line_quotes_paths_cleanly() {
        let cmd = format_service_command_line(
            r"C:\Program Files\ncmesh\ncmesh-vpnd-win.exe",
            "ncmesh0",
            r"C:\ProgramData\ncmesh\default",
            r"\\.\pipe\ncmesh-vpnd",
            Some(r"C:\Program Files\ncmesh\wintun.dll"),
        );
        assert!(cmd.contains("\"C:\\Program Files\\ncmesh\\ncmesh-vpnd-win.exe\" service"));
        assert!(cmd.contains("--adapter \"ncmesh0\""));
        assert!(cmd.contains("--pipe \"\\\\.\\pipe\\ncmesh-vpnd\""));
        assert!(cmd.contains("--wintun-dll \"C:\\Program Files\\ncmesh\\wintun.dll\""));
    }
}
