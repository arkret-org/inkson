//! Windows Setup owns elevation and rollback. A non-elevated copy of the
//! running client waits for shutdown and reopens the same installation.
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use winreg::RegKey;
use winreg::enums::*;

use super::Package;

const UNINSTALL: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Uninstall\org.arkret.inkson_is1";
const APPLY: &str = "--inkson-apply-update";
static PENDING: Mutex<Option<(Package, bool)>> = Mutex::new(None);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    Machine,
    User,
    Portable,
    ProtectedPortable,
}

fn registered(root: winreg::HKEY, dir: &Path) -> bool {
    RegKey::predef(root)
        .open_subkey_with_flags(UNINSTALL, KEY_READ | KEY_WOW64_64KEY)
        .and_then(|key| key.get_value::<OsString, _>("InstallLocation"))
        .and_then(dunce::canonicalize)
        .is_ok_and(|path| path == dir)
}

fn scope(dir: &Path) -> Result<Scope> {
    if registered(HKEY_LOCAL_MACHINE, dir) {
        return Ok(Scope::Machine);
    }
    if registered(HKEY_CURRENT_USER, dir) {
        return Ok(Scope::User);
    }
    // Portable copies have no uninstall record, even on a protected volume.
    match tempfile::NamedTempFile::new_in(dir) {
        Ok(_) => Ok(Scope::Portable),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Ok(Scope::ProtectedPortable),
        Err(e) => Err(e.into()),
    }
}

fn arguments(dir: &Path, scope: Scope) -> Vec<OsString> {
    let mut args: Vec<OsString> = [
        "/SILENT",
        "/SP-",
        "/NORESTART",
        "/NORESTARTAPPLICATIONS",
        "/NOCLOSEAPPLICATIONS",
    ]
    .into_iter()
    .map(Into::into)
    .collect();
    args.push(
        if matches!(scope, Scope::Machine | Scope::ProtectedPortable) {
            "/ALLUSERS"
        } else {
            "/CURRENTUSER"
        }
        .into(),
    );
    if matches!(scope, Scope::Portable | Scope::ProtectedPortable) {
        args.push("/INKSONPORTABLE=1".into());
    }
    for flag in ["/DIR=", "/INKSONUPDATE="] {
        let mut arg = OsString::from(flag);
        arg.push(dunce::simplified(dir));
        args.push(arg);
    }
    args
}

fn root() -> PathBuf {
    crate::state::app_data_dir().join("updates")
}

fn failure() -> PathBuf {
    root().join("install-failed")
}

pub(super) fn failed() -> bool {
    failure().is_file()
}
pub(super) fn retry_blocked(p: &Package) -> bool {
    fs::read_to_string(failure()).is_ok_and(|tag| tag == p.tag)
}

pub(super) fn pending(package: Option<Package>, restart: bool) {
    if let Ok(mut slot) = PENDING.lock() {
        *slot = package.map(|p| (p, restart));
    }
}

// The user may switch to another application during SHA-256 verification.
// Only the UI thread's own visible, unowned top-level window may be closed.
#[allow(
    unsafe_code,
    reason = "Enumerate only windows owned by the calling desktop event thread"
)]
pub(super) fn request_restart(p: Package) -> bool {
    use windows_sys::Win32::Foundation::{HWND, LPARAM};
    use windows_sys::Win32::System::Threading::GetCurrentThreadId;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumThreadWindows, GW_OWNER, GetWindow, GetWindowTextLengthW, IsWindowVisible,
        PostMessageW, WM_CLOSE,
    };

    unsafe extern "system" fn collect(window: HWND, data: LPARAM) -> i32 {
        // SAFETY: EnumThreadWindows invokes this synchronously with the pointer
        // to the local vector below, and supplies a window on this thread.
        unsafe {
            // Wingy also owns a visible, untitled event dispatch window.
            if IsWindowVisible(window) != 0
                && GetWindow(window, GW_OWNER).is_null()
                && GetWindowTextLengthW(window) > 0
            {
                (*(data as *mut Vec<HWND>)).push(window);
            }
        }
        1
    }

    let mut windows = Vec::<HWND>::new();
    // SAFETY: the vector outlives enumeration. WM_CLOSE has no pointer payload.
    unsafe {
        if EnumThreadWindows(
            GetCurrentThreadId(),
            Some(collect),
            std::ptr::from_mut(&mut windows) as LPARAM,
        ) == 0
        {
            return false;
        }
        let [window] = windows.as_slice() else {
            return false;
        };
        if PostMessageW(*window, WM_CLOSE, 0, 0) == 0 {
            return false;
        }
    }
    pending(Some(p), true);
    true
}

fn locked(path: &Path, digest: &str) -> Result<File> {
    // FILE_SHARE_READ prevents replacement between hashing and setup exit.
    let mut file = OpenOptions::new().read(true).share_mode(1).open(path)?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 65536];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    ensure!(hex::encode(hash.finalize()) == digest, "Installer changed");
    Ok(file)
}

fn launch(p: &Package, restart: bool) -> Result<()> {
    let target = dunce::canonicalize(std::env::current_exe()?)?;
    ensure!(
        target
            .file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case("inkson.exe"))
    );
    ensure!(
        target
            .parent()
            .is_some_and(|dir| dir.join("assets").is_dir())
    );
    let digest = p.digest.as_deref().context("Missing SHA-256")?;
    let path = super::download::installer(p);
    let _verified = locked(&path, digest)?;
    let mut helper = tempfile::Builder::new()
        .prefix("inkson-updater-")
        .suffix(".exe")
        .tempfile_in(root())?;
    std::io::copy(&mut File::open(&target)?, &mut helper)?;
    let helper = helper.into_temp_path().keep()?;
    Command::new(&helper)
        .current_dir(root())
        .arg(APPLY)
        .arg(std::process::id().to_string())
        .arg(target)
        .arg(&p.tag)
        .arg(digest)
        .arg(if restart { "restart" } else { "exit" })
        .spawn()?;
    Ok(())
}

pub(crate) fn after_close() {
    let Some((p, restart)) = PENDING.lock().ok().and_then(|mut s| s.take()) else {
        return;
    };
    if let Err(error) = launch(&p, restart) {
        tracing::error!("Could not start installer: {error}");
        let _ = fs::write(failure(), &p.tag);
        if restart && let Ok(exe) = std::env::current_exe() {
            let _ = Command::new(exe).spawn();
        }
    }
}

#[allow(
    unsafe_code,
    reason = "Wait for the original Windows process without requesting any write rights"
)]
fn wait_for_parent(id: u32) -> Result<()> {
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INVALID_PARAMETER, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
    };
    // SAFETY: only a successfully opened handle is waited on and closed once.
    unsafe {
        let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, id);
        if handle.is_null() {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) {
                return Ok(());
            }
            return Err(error.into());
        }
        let result = WaitForSingleObject(handle, 60000);
        CloseHandle(handle);
        ensure!(result == WAIT_OBJECT_0, "Inkson did not exit");
    }
    Ok(())
}

fn apply(dir: &Path, tag: &str, digest: &str) -> Result<()> {
    let version = semver::Version::parse(tag.strip_prefix('v').context("Invalid tag")?)?;
    ensure!(
        version.pre.is_empty()
            && version.build.is_empty()
            && version > semver::Version::parse(env!("CARGO_PKG_VERSION"))?
    );
    let setup = root().join(format!("inkson-{tag}-windows-x64-setup.exe"));
    install(dir, &setup, digest)
}

fn install(dir: &Path, setup: &Path, digest: &str) -> Result<()> {
    let _verified = locked(setup, digest)?;
    let status = Command::new(setup)
        .current_dir(setup.parent().context("Missing setup directory")?)
        .args(arguments(dir, scope(dir)?))
        .status()?;
    ensure!(status.success(), "Setup failed: {status}");
    ensure!(dir.join("inkson.exe").is_file());
    Ok(())
}

pub fn run_helper() -> Result<bool> {
    let mut args = std::env::args_os().skip(1);
    if args.next().is_none_or(|v| v != APPLY) {
        return Ok(false);
    }
    let helper = dunce::canonicalize(std::env::current_exe()?)?;
    ensure!(
        helper.parent() == Some(dunce::canonicalize(root())?.as_path())
            && helper
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("inkson-updater-"))
    );
    let pid = args
        .next()
        .context("Missing parent")?
        .to_string_lossy()
        .parse()?;
    let target = dunce::canonicalize(args.next().context("Missing target")?)?;
    ensure!(
        target
            .file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case("inkson.exe"))
    );
    let dir = target.parent().context("Missing directory")?;
    ensure!(dir.join("assets").is_dir(), "Missing installation assets");
    let tag = args
        .next()
        .context("Missing release")?
        .into_string()
        .map_err(|_| anyhow::anyhow!("Invalid tag"))?;
    let digest = args
        .next()
        .context("Missing digest")?
        .to_string_lossy()
        .into_owned();
    let restart = args.next().is_some_and(|v| v == "restart");
    wait_for_parent(pid)?;
    let result = apply(dir, &tag, &digest);
    if result.is_err() {
        let _ = fs::write(failure(), &tag);
    } else {
        let _ = fs::remove_file(failure());
    }
    if restart {
        Command::new(&target).current_dir(dir).spawn()?;
    }
    result?;
    Ok(true)
}

pub(super) fn cleanup() {
    if root().is_absolute()
        && let Ok(entries) = fs::read_dir(root())
    {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with("inkson-updater-") && name.ends_with(".exe") {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn keeps_scope_and_passes_normal_drive_paths_as_one_argument() {
        for (scope, flag, portable) in [
            (Scope::Machine, "/ALLUSERS", false),
            (Scope::User, "/CURRENTUSER", false),
            (Scope::Portable, "/CURRENTUSER", true),
            (Scope::ProtectedPortable, "/ALLUSERS", true),
        ] {
            let args = arguments(Path::new(r"\\?\D:\Program Files\Inkson 测试"), scope);
            for required in [
                flag,
                r"/DIR=D:\Program Files\Inkson 测试",
                r"/INKSONUPDATE=D:\Program Files\Inkson 测试",
                "/SILENT",
                "/NORESTARTAPPLICATIONS",
            ] {
                assert!(args.iter().any(|arg| arg == required));
            }
            assert_eq!(args.iter().any(|a| a == "/INKSONPORTABLE=1"), portable);
        }
    }
    #[test]
    #[ignore = "Requires a packaged installer and an isolated installation created by CI"]
    fn packaged_upgrade() -> Result<()> {
        let dir = dunce::canonicalize(std::env::var_os("INKSON_SMOKE_DIR").context("dir")?)?;
        let setup = dunce::canonicalize(std::env::var_os("INKSON_SMOKE_SETUP").context("setup")?)?;
        ensure!(format!("{:?}", scope(&dir)?) == std::env::var("INKSON_SMOKE_SCOPE")?);
        install(&dir, &setup, &std::env::var("INKSON_SMOKE_DIGEST")?)
    }

    #[test]
    fn installer_must_remain_locked_and_match() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("setup.exe");
        fs::write(&path, b"setup").unwrap();
        let digest = hex::encode(Sha256::digest(b"setup"));
        let guard = locked(&path, &digest).unwrap();
        assert!(fs::write(&path, b"altered").is_err());
        drop(guard);
        fs::write(&path, b"altered").unwrap();
        assert!(locked(&path, &digest).is_err());
    }
}
