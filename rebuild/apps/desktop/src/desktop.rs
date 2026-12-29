use std::{env, error::Error, fs, os::windows::fs::MetadataExt, path::Path, sync::mpsc};

use tauri::{
    webview::{NewWindowResponse, PlatformWebview},
    Url, WebviewUrl, WebviewWindowBuilder,
};
use webview2_com::{
    take_pwstr, DownloadStartingEventHandler, LaunchingExternalUriSchemeEventHandler,
    Microsoft::Web::WebView2::Win32::{
        ICoreWebView2Environment7, ICoreWebView2Settings4, ICoreWebView2_13, ICoreWebView2_18,
        ICoreWebView2_22, ICoreWebView2_4, COREWEBVIEW2_PERMISSION_STATE_DENY,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL, COREWEBVIEW2_WEB_RESOURCE_REQUEST_SOURCE_KINDS_ALL,
    },
    NavigationStartingEventHandler, PermissionRequestedEventHandler,
    WebResourceRequestedEventHandler,
};
use windows::core::{Interface, HSTRING, PWSTR};

use crate::{instance::Instance, origin, FAILED, INVALID};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn allowed(url: &Url, port: u16) -> bool {
    url.scheme() == "http"
        && url.host_str() == Some("127.0.0.1")
        && url.port() == Some(port)
        && url.username().is_empty()
        && url.password().is_none()
}

fn private_directory(path: &Path) -> Result<()> {
    fs::create_dir_all(path)?;
    let attrs = path.symlink_metadata()?;
    const REPARSE_POINT: u32 = 0x400;
    if !attrs.is_dir() || attrs.file_attributes() & REPARSE_POINT != 0 {
        return Err("invalid viewer directory".into());
    }
    Ok(())
}

// Called on the UI thread while the webview is still blank. Never fall back
// to a shared profile or to the older document-only resource filter.
fn secure(platform: PlatformWebview, directory: &Path, port: u16) -> Result<()> {
    // All COM interfaces and registered callbacks stay in the originating
    // WebView2 apartment. take_pwstr releases each returned COM string.
    unsafe {
        let env = platform.environment();
        let view = platform.controller().CoreWebView2()?;
        let mut actual = PWSTR::null();
        env.cast::<ICoreWebView2Environment7>()?
            .UserDataFolder(&mut actual)?;
        let actual = take_pwstr(actual);
        if fs::canonicalize(actual)? != fs::canonicalize(directory)? {
            return Err("unexpected WebView2 user data folder".into());
        }
        let mut private = Default::default();
        view.cast::<ICoreWebView2_13>()?
            .Profile()?
            .IsInPrivateModeEnabled(&mut private)?;
        if !private.as_bool() {
            return Err("private profile unavailable".into());
        }
        let settings = view.Settings()?.cast::<ICoreWebView2Settings4>()?;
        settings.SetAreDefaultContextMenusEnabled(false)?;
        settings.SetAreDevToolsEnabled(false)?;
        settings.SetAreBrowserAcceleratorKeysEnabled(false)?;
        settings.SetAreHostObjectsAllowed(false)?;
        settings.SetIsWebMessageEnabled(false)?;
        settings.SetIsGeneralAutofillEnabled(false)?;
        settings.SetIsPasswordAutosaveEnabled(false)?;
        settings.SetIsStatusBarEnabled(false)?;

        // WebView2 keeps each handler registered until the view is destroyed.
        let mut token = 0;
        view.add_PermissionRequested(
            &PermissionRequestedEventHandler::create(Box::new(|_, args| {
                if let Some(args) = args {
                    args.SetState(COREWEBVIEW2_PERMISSION_STATE_DENY)?;
                }
                Ok(())
            })),
            &mut token,
        )?;
        view.add_FrameNavigationStarting(
            &NavigationStartingEventHandler::create(Box::new(|_, args| {
                if let Some(args) = args {
                    args.SetCancel(true)?;
                }
                Ok(())
            })),
            &mut token,
        )?;
        view.cast::<ICoreWebView2_18>()?
            .add_LaunchingExternalUriScheme(
                &LaunchingExternalUriSchemeEventHandler::create(Box::new(|_, args| {
                    if let Some(args) = args {
                        args.SetCancel(true)?;
                    }
                    Ok(())
                })),
                &mut token,
            )?;
        view.cast::<ICoreWebView2_4>()?.add_DownloadStarting(
            &DownloadStartingEventHandler::create(Box::new(|_, args| {
                if let Some(args) = args {
                    args.SetCancel(true)?;
                    args.SetHandled(true)?;
                }
                Ok(())
            })),
            &mut token,
        )?;
        view.cast::<ICoreWebView2_22>()?
            .AddWebResourceRequestedFilterWithRequestSourceKinds(
                &HSTRING::from("*"),
                COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL,
                COREWEBVIEW2_WEB_RESOURCE_REQUEST_SOURCE_KINDS_ALL,
            )?;
        view.add_WebResourceRequested(
            &WebResourceRequestedEventHandler::create(Box::new(move |_, args| {
                if let Some(args) = args {
                    let mut uri = PWSTR::null();
                    let accepted = args.Request().and_then(|r| r.Uri(&mut uri)).is_ok()
                        && Url::parse(&take_pwstr(uri)).is_ok_and(|url| allowed(&url, port));
                    if !accepted {
                        let deny = env.CreateWebResourceResponse(
                            None,
                            403,
                            &HSTRING::from("Forbidden"),
                            &HSTRING::from("Cache-Control: no-store\r\n"),
                        )?;
                        args.SetResponse(&deny)?;
                    }
                }
                Ok(())
            })),
            &mut token,
        )?;
    }
    Ok(())
}

fn viewer_directory(root: &Path) -> Result<std::path::PathBuf> {
    if !root.is_absolute() || root.parent().is_none() || !root.is_dir() {
        return Err("invalid viewer profile".into());
    }
    private_directory(root)?;
    Ok(root.join("Workbench-WebView2"))
}

fn open(app: &tauri::App, port: u16, instance: Instance) -> Result<()> {
    // The launcher pins this executable inside the protected profile. The OS
    // app-local directory is shared by every installation of this viewer.
    let executable = env::current_exe()?;
    let root = executable.parent().ok_or("missing viewer profile")?;
    let directory = viewer_directory(root)?;
    private_directory(&directory)?;
    let window = WebviewWindowBuilder::new(
        app,
        "workbench",
        WebviewUrl::External(Url::parse("about:blank")?),
    )
    .title("OmniForge Workbench · Local")
    .inner_size(1180.0, 820.0)
    .min_inner_size(420.0, 500.0)
    .visible(false)
    .data_directory(directory.clone())
    .incognito(true)
    .devtools(false)
    .disable_drag_drop_handler()
    .additional_browser_args(
        "--no-proxy-server --no-first-run --disable-background-networking --disable-sync",
    )
    .on_navigation(move |url| allowed(url, port))
    .on_new_window(|_, _| NewWindowResponse::Deny)
    .build()?;

    // The pinned Windows runtime executes with_webview synchronously on
    // this thread. If that changes, fail without navigating or waiting.
    let (tx, rx) = mpsc::channel();
    window.with_webview(move |platform| {
        let _ = tx.send(secure(platform, &directory, port).is_ok());
    })?;
    if rx.try_recv() != Ok(true) {
        return Err("viewer policy unavailable".into());
    }
    instance.listen(app.handle().clone())?;
    window.navigate(Url::parse(&format!("http://127.0.0.1:{port}/"))?)?;
    window.show()?;
    window.set_focus()?;
    Ok(())
}

pub fn run() -> u8 {
    let Some(port) = origin(env::args_os().skip(1)) else {
        return INVALID;
    };
    // No ambient debugging arguments, browser path or profile overrides.
    if env::vars_os().any(|(name, _)| {
        let key = name.to_string_lossy().to_ascii_uppercase();
        key.starts_with("WEBVIEW2_") || key.starts_with("TAURI_")
    }) {
        return INVALID;
    }
    if !crate::instance::supervised(port) {
        return INVALID;
    }
    let instance = match Instance::claim(port) {
        Ok(instance) => instance,
        Err(code) => return code,
    };
    let app = tauri::Builder::default()
        // The hosted page has no native API. Do not inject an invoke key.
        .invoke_system("")
        .setup(move |app| {
            if open(app, port, instance).is_err() {
                app.handle().exit(i32::from(FAILED));
            }
            Ok(())
        })
        .build(tauri::generate_context!());
    match app {
        Ok(app) => u8::try_from(app.run_return(|_, _| {})).unwrap_or(FAILED),
        Err(_) => FAILED,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_stays_with_the_supervised_profile() {
        let exe = env::current_exe().unwrap();
        let profile = exe.parent().unwrap();
        assert_eq!(
            viewer_directory(profile).unwrap(),
            profile.join("Workbench-WebView2")
        );
        assert!(viewer_directory(Path::new(".")).is_err());
        assert!(viewer_directory(&exe).is_err());
    }

    #[test]
    fn navigation_and_resource_origin_are_bound_to_the_launcher() {
        for (text, expected) in [
            ("http://127.0.0.1:8827/cases/?view=research", true),
            ("http://127.0.0.1:8827/api/auth/session", true),
            ("http://owner@127.0.0.1:8827/", false),
            ("http://127.0.0.1:8837/", false),
            ("http://localhost:8827/", false),
            ("https://127.0.0.1:8827/", false),
            ("https://example.invalid/", false),
            ("file:///C:/", false),
            ("data:text/plain,fixture", false),
            ("http://ipc.localhost/", false),
            ("about:blank", false),
        ] {
            assert_eq!(allowed(&Url::parse(text).unwrap(), 8827), expected);
        }
    }
}
