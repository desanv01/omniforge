//! Same Windows logon session, one owner window. A second invocation can
//! signal focus only. There is no command channel or forwarded launch data.
use std::{
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::null,
    thread,
    time::Duration,
};

use tauri::Manager;
use windows_sys::Win32::{
    Foundation::{GetLastError, SetLastError, ERROR_ALREADY_EXISTS, ERROR_SUCCESS, WAIT_OBJECT_0},
    System::Threading::{
        CreateEventW, CreateMutexW, OpenEventW, OpenMutexW, SetEvent, WaitForSingleObject,
        EVENT_MODIFY_STATE, INFINITE,
    },
};

use crate::{BUSY, FAILED, FOCUSED};

pub struct Instance {
    _mutex: OwnedHandle,
    focus: OwnedHandle,
}

fn name(suffix: &str) -> Vec<u16> {
    format!(r"Local\OmniForge.Workbench.Desktop.v1.{suffix}")
        .encode_utf16()
        .chain([0])
        .collect()
}

// A one-use random marker is passed via the managed launcher's private pipe.
// A raw URL, stale marker or closed parent cannot start a managed session.
pub fn supervised(port: u16) -> bool {
    use std::io::Read;
    let mut input = std::io::stdin();
    let mut header = [0u8; 32];
    if input.read_exact(&mut header).is_err() || !header.iter().all(u8::is_ascii_hexdigit) {
        return false;
    }
    let marker = name(&format!(
        "Supervised.{port}.{}",
        String::from_utf8_lossy(&header)
    ));
    unsafe {
        let handle = OpenMutexW(0x00100000, 0, marker.as_ptr());
        if handle.is_null() {
            return false;
        }
        drop(OwnedHandle::from_raw_handle(handle));
    }
    thread::Builder::new()
        .name("workbench-owner".into())
        .spawn(move || {
            // No further data is valid. EOF, unexpected input or pipe failure
            // all mean the supervised lifetime is over.
            let _ = input.read_exact(&mut [0u8; 1]);
            std::process::exit(i32::from(FAILED));
        })
        .is_ok()
}

impl Instance {
    pub fn claim(port: u16) -> Result<Self, u8> {
        let guard = name("Owner");
        let event = name(&format!("Focus.{port}"));
        // Windows copies these NUL-terminated strings during the calls.
        // The handles are not inherited. Keeping the named mutex open, without
        // taking ownership, is sufficient for the existence check.
        unsafe {
            SetLastError(ERROR_SUCCESS);
            let handle = CreateMutexW(null(), 0, guard.as_ptr());
            let exists = GetLastError() == ERROR_ALREADY_EXISTS;
            if handle.is_null() {
                return Err(FAILED);
            }
            let mutex = OwnedHandle::from_raw_handle(handle);
            if exists {
                // The owner may still be between mutex and event creation.
                for _ in 0..10 {
                    let handle = OpenEventW(EVENT_MODIFY_STATE, 0, event.as_ptr());
                    if !handle.is_null() {
                        let focus = OwnedHandle::from_raw_handle(handle);
                        return Err(if SetEvent(focus.as_raw_handle()) != 0 {
                            FOCUSED
                        } else {
                            FAILED
                        });
                    }
                    thread::sleep(Duration::from_millis(50));
                }
                return Err(BUSY);
            }
            SetLastError(ERROR_SUCCESS);
            let handle = CreateEventW(null(), 0, 0, event.as_ptr());
            let stale = GetLastError() == ERROR_ALREADY_EXISTS;
            if handle.is_null() {
                return Err(FAILED);
            }
            let focus = OwnedHandle::from_raw_handle(handle);
            if stale {
                return Err(BUSY);
            }
            Ok(Self {
                _mutex: mutex,
                focus,
            })
        }
    }

    pub fn listen(self, app: tauri::AppHandle) -> std::io::Result<()> {
        thread::Builder::new()
            .name("workbench-focus".into())
            .spawn(move || {
                // Keep both handles alive for the entire window lifetime.
                let instance = self;
                loop {
                    // The auto-reset event is owned by this thread, and the
                    // process exits on final window closure.
                    let result =
                        unsafe { WaitForSingleObject(instance.focus.as_raw_handle(), INFINITE) };
                    if result != WAIT_OBJECT_0 {
                        app.exit(i32::from(FAILED));
                        break;
                    }
                    let Some(window) = app.get_webview_window("workbench") else {
                        break;
                    };
                    let _ = window.show();
                    let _ = window.unminimize();
                    let _ = window.set_focus();
                }
            })?;
        Ok(())
    }
}
