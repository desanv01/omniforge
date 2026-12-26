#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod desktop;
#[cfg(windows)]
mod instance;

const INVALID: u8 = 2;
#[cfg(windows)]
const FAILED: u8 = 3;
#[cfg(windows)]
const BUSY: u8 = 4;
#[cfg(windows)]
const FOCUSED: u8 = 5;

#[cfg(any(windows, test))]
fn origin(args: impl IntoIterator<Item = std::ffi::OsString>) -> Option<u16> {
    let mut args = args.into_iter();
    let value = args.next()?.into_string().ok()?;
    if args.next().is_some() {
        return None;
    }
    let digits = value.strip_prefix("http://127.0.0.1:")?.strip_suffix('/')?;
    let port = digits.parse::<u16>().ok()?;
    (port >= 1024
        && !matches!(port, 8787 | 8788 | 8797 | 8798 | 8807 | 8808 | 8817 | 8818)
        && digits == port.to_string())
    .then_some(port)
}

fn main() -> std::process::ExitCode {
    #[cfg(windows)]
    return desktop::run().into();
    #[cfg(not(windows))]
    std::process::ExitCode::from(INVALID)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    #[test]
    fn only_one_canonical_root_with_an_explicit_port() {
        assert_eq!(origin(Vec::<OsString>::new()), None);
        assert_eq!(origin(["http://127.0.0.1:1024/".into()]), Some(1024));
        assert_eq!(origin(["http://127.0.0.1:65535/".into()]), Some(65535));
        assert_eq!(
            origin(["http://127.0.0.1:8827/".into(), "extra".into()]),
            None
        );
        for invalid in [
            "http://127.0.0.1:8827",
            "http://127.0.0.1:8827//",
            "http://127.0.0.1:8827/login/",
            "http://127.0.0.1:8827/?x",
            "http://127.0.0.1:8827/#x",
            "http://127.0.0.1:8827/ ",
            "http://127.0.0.1:08827/",
            "http://127.0.0.1:+8827/",
            "http://127.0.0.1:8817/",
            "http://127.0.0.1:1023/",
            "http://127.0.0.1:65536/",
            "http://localhost:8827/",
            "http://[::1]:8827/",
            "http://127.0.0.1:8827@other.invalid/",
            "http://owner@127.0.0.1:8827/",
            "https://127.0.0.1:8827/",
            "file:///",
        ] {
            assert_eq!(origin([invalid.into()]), None);
        }
    }
}
