use std::process::Command;

const HELP: &str = "cargo xtask [--dry-run] build web|desktop|android [ARGS]
cargo xtask [--dry-run] check platforms [linux|windows|macos|ios|android ...]
cargo xtask [--dry-run] package windows|linux|macos [ARGS]
cargo xtask [--dry-run] release-check";
const PLATFORMS: &[(&str, &str, Option<&str>)] = &[
    ("linux", "x86_64-unknown-linux-gnu", None),
    ("windows", "x86_64-pc-windows-gnu", None),
    ("macos", "aarch64-apple-darwin", None),
    ("ios", "aarch64-apple-ios", Some("mobile-ios")),
    ("android", "aarch64-linux-android", Some("mobile-android")),
];

fn build<'a>(kind: &str, tail: &[&'a str]) -> Result<Vec<&'a str>, String> {
    let script = match kind {
        "web" => "scripts/build_web.py",
        "desktop" => "scripts/build_desktop.py",
        "android" => "scripts/build_android.py",
        _ => return Err(format!("unknown build: {kind}")),
    };
    let mut command = vec!["python", script];
    command.extend_from_slice(tail);
    Ok(command)
}

fn plan<'a>(args: &[&'a str]) -> Result<Vec<Vec<&'a str>>, String> {
    match args {
        ["build", kind, tail @ ..] => Ok(vec![build(kind, tail)?]),
        ["check", "platforms", requested @ ..] => {
            for name in requested {
                if !PLATFORMS.iter().any(|p| p.0 == *name) {
                    return Err(format!("unknown platform: {name}"));
                }
            }
            let mut steps = vec![];
            for &(name, target, feature) in PLATFORMS {
                if !requested.is_empty() && !requested.contains(&name) {
                    continue;
                }
                let mut cmd = vec!["cargo", "check", "--locked", "--target", target];
                if let Some(feature) = feature {
                    cmd.extend(["--features", feature]);
                }
                steps.push(cmd);
            }
            Ok(steps)
        }
        ["package", kind, tail @ ..] => {
            let script = match *kind {
                "linux" => "scripts/linux-package-local.ps1",
                "windows" => "scripts/windows-msi-local.ps1",
                "macos" => "scripts/macos-bundle-local.ps1",
                _ => return Err(format!("unknown package: {kind}")),
            };
            let mut package = vec!["pwsh", "-NoProfile", "-File", script];
            package.extend_from_slice(tail);
            if tail.contains(&"-BinaryPath") {
                Ok(vec![package])
            } else {
                Ok(vec![build("desktop", &["--release"])?, package])
            }
        }
        ["release-check"] => {
            let npm = if cfg!(windows) { "npm.cmd" } else { "npm" };
            Ok(vec![
                vec!["cargo", "+nightly", "fmt", "-p", "inkson", "--", "--check"],
                vec![
                    "cargo",
                    "clippy",
                    "--locked",
                    "--features",
                    "app",
                    "--all-targets",
                    "--",
                    "-D",
                    "warnings",
                ],
                vec!["cargo", "test", "--locked", "--features", "app"],
                build("web", &[])?,
                vec![npm, "ci"],
                vec![npm, "run", "e2e"],
            ])
        }
        _ => Err(HELP.into()),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    if matches!(args.as_slice(), ["--help" | "-h"]) {
        println!("{HELP}");
        return Ok(());
    }
    let dry = args.first() == Some(&"--dry-run");
    let args = &args[usize::from(dry)..];
    let steps = plan(args)?;
    if !dry
        && let ["package", platform, ..] = args
        && *platform != std::env::consts::OS
    {
        return Err(format!("package {platform} requires a {platform} host").into());
    }
    for step in steps {
        let mut command = Command::new(step[0]);
        command.args(&step[1..]);
        eprintln!("{command:?}");
        if !dry {
            let status = command.status()?;
            if !status.success() {
                std::process::exit(status.code().unwrap_or(1))
            }
        }
    }
    Ok(())
}

#[test]
fn platform_selection() {
    assert_eq!(plan(&["check", "platforms"]).unwrap().len(), 5);
    let mobile = plan(&["check", "platforms", "ios", "android"]).unwrap();
    assert_eq!(mobile.len(), 2);
    assert_eq!(mobile[1].last(), Some(&"mobile-android"));
    assert!(plan(&["check", "platforms", "other"]).is_err());
}

#[test]
fn release_order_and_arguments() {
    let package = plan(&["package", "macos", "-DistDir", "path with spaces"]).unwrap();
    assert_eq!(
        package[0],
        ["python", "scripts/build_desktop.py", "--release"]
    );
    assert_eq!(package[1].last(), Some(&"path with spaces"));
    let release = plan(&["release-check"]).unwrap();
    assert_eq!(release[3], ["python", "scripts/build_web.py"]);
    assert_eq!(&release[5][1..], ["run", "e2e"]);
    assert_eq!(
        plan(&["package", "linux", "-BinaryPath", "existing"])
            .unwrap()
            .len(),
        1
    );
    assert!(plan(&["package", "invalid"]).is_err());
}
