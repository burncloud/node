//! Isolated native Windows read-share compatibility experiment, not product code.
//! All destructive controls touch newly created synthetic fixture copies only.
#![forbid(unsafe_code)]
use std::fs::{File, OpenOptions};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::{
    env, fs, io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const FILE_SHARE_READ: u32 = 1;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const EMBED_SHA: &str = "797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662";

fn require(ok: bool, detail: &str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(detail))
    }
}
fn read_guard(path: &Path) -> io::Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let m = f.metadata()?;
    require(
        m.is_file() && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        "expected ordinary non-reparse file",
    )?;
    Ok(f)
}
fn attempt_child(action: &str, p: &Path) -> io::Result<()> {
    match action {
        "write" => {
            drop(OpenOptions::new().write(true).open(p)?);
            Ok(())
        }
        "truncate" => {
            drop(OpenOptions::new().write(true).truncate(true).open(p)?);
            Ok(())
        }
        "rename" => fs::rename(p, p.with_extension("moved")),
        "delete" => fs::remove_file(p),
        _ => Err(io::Error::other("unknown synthetic operation")),
    }
}
fn operation(exe: &Path, action: &str, p: &Path, blocked: bool) -> io::Result<i32> {
    let out = Command::new(exe)
        .args(["--child", action])
        .arg(p)
        .stdin(Stdio::null())
        .output()?;
    let value = String::from_utf8(out.stdout).map_err(io::Error::other)?;
    let code: i32 = value.trim().parse().map_err(io::Error::other)?;
    if blocked {
        require(
            !out.status.success() && matches!(code, 32 | 5),
            "independent process did not report sharing violation/access denied",
        )?;
    } else {
        require(
            out.status.success() && code == 0,
            "positive control failed after guard release",
        )?;
    }
    Ok(code)
}
fn run(root: &Path, native: &Path, fixture: &Path) -> io::Result<()> {
    require(
        root.is_absolute() && native.is_absolute() && fixture.is_absolute(),
        "absolute scoped paths required",
    )?;
    require(
        native.is_file() && fixture.is_file(),
        "missing pinned inputs",
    )?;
    fs::create_dir(root)?;
    let child_exe = env::current_exe()?;
    let dir = root.join("synthetic");
    fs::create_dir(&dir)?;
    let dummy = dir.join("probe.bin");
    fs::write(&dummy, b"fixed synthetic bytes")?;
    let held = read_guard(&dummy)?;
    let w = operation(&child_exe, "write", &dummy, true)?;
    let t = operation(&child_exe, "truncate", &dummy, true)?;
    let r = operation(&child_exe, "rename", &dummy, true)?;
    let d = operation(&child_exe, "delete", &dummy, true)?;
    require(
        fs::read(&dummy)? == b"fixed synthetic bytes",
        "guarded bytes changed",
    )?;
    let sibling = dir.join("sibling.bin");
    fs::write(&sibling, b"ordinary sibling maintenance")?;
    fs::remove_file(sibling)?;
    // Ancestor rename can vary by OS/filesystem. Record actual behavior, not a
    // broader path-integrity claim. Restore the isolated name before continuing.
    let alternate_dir = root.join("synthetic-renamed");
    let ancestor_rename_allowed = match fs::rename(&dir, &alternate_dir) {
        Ok(()) => {
            fs::rename(&alternate_dir, &dir)?;
            true
        }
        Err(e) => {
            require(
                matches!(e.raw_os_error(), Some(32 | 5)),
                "unexpected ancestor rename failure",
            )?;
            false
        }
    };
    drop(held);
    operation(&child_exe, "write", &dummy, false)?;
    operation(&child_exe, "truncate", &dummy, false)?;
    require(fs::metadata(&dummy)?.len() == 0, "positive truncate failed")?;
    operation(&child_exe, "rename", &dummy, false)?;
    operation(&child_exe, "delete", &dummy.with_extension("moved"), false)?;
    let weight = root.join("weights.gguf");
    fs::copy(fixture, &weight)?;
    let model_guard = read_guard(&weight)?;
    let model_write = operation(&child_exe, "write", &weight, true)?;
    let model_rename = operation(&child_exe, "rename", &weight, true)?;
    let model_delete = operation(&child_exe, "delete", &weight, true)?;
    // Already-built exact native CPU executable opens and loads the pinned
    // valid embedding model while the independent process holds the read guard.
    let output = Command::new(native)
        .arg("infer")
        .arg(&weight)
        .args([
            "The shared node verifies a pinned model.",
            "--json",
            "--embed",
            "--sha256",
            EMBED_SHA,
        ])
        .env("BURNCLOUD_REGISTRY", "off")
        .env("BURNCLOUD_P2P", "off")
        .env("BURNCLOUD_NUM_THREAD", "1")
        .env("BURNCLOUD_MODELS", root.join("unused-model-store"))
        .stdin(Stdio::null())
        .output()?;
    fs::write(root.join("embedding.json"), &output.stdout)?;
    require(
        output.status.success(),
        "native fixed embedding inference failed while guard held",
    )?;
    require(
        !root.join("unused-model-store").exists(),
        "standalone inference modified model store",
    )?;
    drop(model_guard);
    operation(&child_exe, "write", &weight, false)?;
    operation(&child_exe, "rename", &weight, false)?;
    fs::rename(weight.with_extension("moved"), &weight)?;
    fs::write(
        root.join("guard-result.json"),
        format!(
            "{{\"passed\":true,\"synthetic_write_error\":{w},\"synthetic_truncate_error\":{t},\"synthetic_rename_error\":{r},\"synthetic_delete_error\":{d},\"sibling_maintenance\":true,\"ancestor_rename_allowed\":{ancestor_rename_allowed},\"post_drop_mutations\":true,\"model_write_error\":{model_write},\"model_rename_error\":{model_rename},\"model_delete_error\":{model_delete},\"actual_native_embedding_child_exit\":0,\"model_guard_release\":true}}\n"
        ),
    )?;
    Ok(())
}
fn main() -> io::Result<()> {
    let args: Vec<_> = env::args_os().collect();
    match args.get(1).and_then(|s| s.to_str()) {
        Some("--child") if args.len() == 4 => {
            let action = args[2]
                .to_str()
                .ok_or_else(|| io::Error::other("bad action"))?;
            match attempt_child(action, &PathBuf::from(&args[3])) {
                Ok(()) => println!("0"),
                Err(e) => {
                    println!("{}", e.raw_os_error().unwrap_or(-1));
                    std::process::exit(3);
                }
            }
            Ok(())
        }
        Some("--run") if args.len() == 5 => run(
            Path::new(&args[2]),
            Path::new(&args[3]),
            Path::new(&args[4]),
        ),
        _ => Err(io::Error::other("usage: --run ROOT NATIVE_EXE PINNED_GGUF")),
    }
}
