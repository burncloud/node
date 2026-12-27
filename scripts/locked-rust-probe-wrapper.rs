// Experiment-only Rust wrapper. Do not use on the product or general builds.
// Only exact, pinned, expected unstable-feature probes are sent directly to
// rustc. All other invocations (including stable probes) use real sccache.
// Both compiler outputs and the actual exit status are preserved.
use std::{
    env,
    ffi::{OsStr, OsString},
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    process::{self, Command},
};

struct Probe {
    id: &'static str,
    root: &'static str,
    source: &'static str,
    cfg: Option<&'static str>,
    edition: &'static str,
    crate_name: &'static str,
    bytes: &'static [u8],
}

const PROBES: &[Probe] = &[
    Probe {
        id: "anyhow_unstable",
        root: "anyhow-1.0.105",
        source: "src/nightly.rs",
        cfg: Some("--cfg=anyhow_build_probe"),
        edition: "--edition=2018",
        crate_name: "--crate-name=anyhow",
        bytes: include_bytes!(concat!(
            env!("BURNCLOUD_PROBE_FIXTURES"),
            "/anyhow_unstable.rs"
        )),
    },
    Probe {
        id: "proc_macro2_unstable",
        root: "proc-macro2-1.0.107",
        source: "src/probe/proc_macro_span.rs",
        cfg: Some("--cfg=procmacro2_build_probe"),
        edition: "--edition=2021",
        crate_name: "--crate-name=proc_macro2",
        bytes: include_bytes!(concat!(
            env!("BURNCLOUD_PROBE_FIXTURES"),
            "/proc_macro2_unstable.rs"
        )),
    },
    Probe {
        id: "thiserror_unstable",
        root: "thiserror-2.0.24",
        source: "build/probe.rs",
        cfg: None,
        edition: "--edition=2018",
        crate_name: "--crate-name=thiserror",
        bytes: include_bytes!(concat!(
            env!("BURNCLOUD_PROBE_FIXTURES"),
            "/thiserror_unstable.rs"
        )),
    },
];

fn exact_match(
    probe: &Probe,
    args: &[OsString],
    cwd: &Path,
    out_dir: &Path,
    bootstrap: bool,
) -> bool {
    if bootstrap
        || cwd.file_name() != Some(OsStr::new(probe.root))
        || !out_dir.is_absolute()
        || out_dir.file_name() != Some(OsStr::new("probe"))
    {
        return false;
    }
    let mut expected: Vec<OsString> = probe.cfg.into_iter().map(OsString::from).collect();
    expected.extend(
        [
            probe.edition,
            probe.crate_name,
            "--crate-type=lib",
            "--cap-lints=allow",
            "--emit=dep-info,metadata",
            "--out-dir",
        ]
        .map(OsString::from),
    );
    expected.push(out_dir.as_os_str().to_owned());
    // Match the build scripts' Path::join construction; no extra arguments.
    let source: PathBuf = probe.source.split('/').collect();
    expected.push(source.into_os_string());
    expected.extend(["--target", "x86_64-pc-windows-msvc"].map(OsString::from));
    if args != expected {
        return false;
    }
    fs::read(cwd.join(probe.source)).is_ok_and(|bytes| bytes == probe.bytes)
}

fn required_path(name: &str) -> io::Result<PathBuf> {
    let path = env::var_os(name)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "missing absolute experiment path",
            )
        })?;
    Ok(path)
}

fn probe_for(args: &[OsString], rustc: &Path) -> Option<&'static Probe> {
    let (compiler, tail) = args.split_first()?;
    if fs::canonicalize(compiler).ok()? != fs::canonicalize(rustc).ok()? {
        return None;
    }
    let cwd = env::current_dir().ok()?;
    let manifest = fs::canonicalize(env::var_os("CARGO_MANIFEST_DIR")?).ok()?;
    if fs::canonicalize(&cwd).ok()? != manifest {
        return None;
    }
    let out_dir = PathBuf::from(env::var_os("OUT_DIR")?).join("probe");
    PROBES.iter().find(|probe| {
        exact_match(
            probe,
            tail,
            &cwd,
            &out_dir,
            env::var_os("RUSTC_BOOTSTRAP").is_some(),
        )
    })
}

fn run() -> io::Result<i32> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let sccache = required_path("BURNCLOUD_REAL_SCCACHE")?;
    let rustc = required_path("BURNCLOUD_PROBE_RUSTC")?;
    let audit = required_path("BURNCLOUD_PROBE_AUDIT")?;
    if let Some(probe) = probe_for(&args, &rustc) {
        let output = Command::new(&args[0]).args(&args[1..]).output()?;
        // The upstream build scripts suppress stderr; preserve it anyway.
        io::stdout().write_all(&output.stdout)?;
        io::stderr().write_all(&output.stderr)?;
        let code = output.status.code().unwrap_or(125);
        let e0554 = output.stderr.windows(5).any(|window| window == b"E0554");
        // Bounded, per-process, create-new receipt. No environment or args.
        let file = audit.join(format!("{}-{}.json", probe.id, process::id()));
        let mut file = OpenOptions::new().write(true).create_new(true).open(file)?;
        writeln!(
            file,
            "{{\"id\":\"{}\",\"exit\":{},\"e0554\":{}}}",
            probe.id, code, e0554
        )?;
        file.sync_all()?;
        Ok(code)
    } else {
        Ok(Command::new(sccache)
            .args(args)
            .status()?
            .code()
            .unwrap_or(125))
    }
}

fn main() {
    match run() {
        Ok(code) => process::exit(code),
        Err(error) => {
            eprintln!("Locked probe wrapper failed: {}", error.kind());
            process::exit(125);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_three_probes_only() {
        let temp = env::temp_dir().join(format!("burncloud-rust-probe-unit-{}", process::id()));
        fs::create_dir(&temp).unwrap();
        let out = temp.join("out").join("probe");
        for probe in PROBES {
            let cwd = temp.join(probe.root);
            let src = cwd.join(probe.source);
            fs::create_dir_all(src.parent().unwrap()).unwrap();
            fs::write(&src, probe.bytes).unwrap();
            let mut args: Vec<_> = probe.cfg.into_iter().map(OsString::from).collect();
            args.extend(
                [
                    probe.edition,
                    probe.crate_name,
                    "--crate-type=lib",
                    "--cap-lints=allow",
                    "--emit=dep-info,metadata",
                    "--out-dir",
                ]
                .map(OsString::from),
            );
            args.push(out.as_os_str().to_owned());
            let relative: PathBuf = probe.source.split('/').collect();
            args.push(relative.into_os_string());
            args.extend(["--target", "x86_64-pc-windows-msvc"].map(OsString::from));
            assert!(exact_match(probe, &args, &cwd, &out, false));
            assert!(!exact_match(probe, &args, &cwd, &out, true));
            assert!(!exact_match(probe, &args, &temp, &out, false));
            let mut extended = args.clone();
            extended.push("--cfg=unexpected".into());
            assert!(!exact_match(probe, &extended, &cwd, &out, false));
            let mut altered = args.clone();
            *altered.last_mut().unwrap() = "x86_64-unknown-linux-gnu".into();
            assert!(!exact_match(probe, &altered, &cwd, &out, false));
            let mut altered = args.clone();
            let index = altered.len() - 3;
            altered[index] = "src/probe/proc_macro_span_location.rs".into();
            assert!(!exact_match(probe, &altered, &cwd, &out, false));
            fs::write(&src, b"altered").unwrap();
            assert!(!exact_match(probe, &args, &cwd, &out, false));
        }
        fs::remove_dir_all(temp).unwrap();
    }
}
