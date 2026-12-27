#![forbid(unsafe_code)]
#[cfg(windows)]
fn main() -> std::io::Result<()> {
    use cigar_windows_ipc::{
        PrivateStorageDirectory, create_or_validate_owner_only_directory,
        create_owner_only_credential_file, file_owner_sid, open_owner_only_credential_file,
        replace_owner_only_file_write_through, validate_owner_only_directory,
    };
    use std::fs::{self, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::path::Path;
    use std::process::Command;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, READ_CONTROL,
    };

    fn ensure(ok: bool, message: &'static str) -> io::Result<()> {
        if ok {
            Ok(())
        } else {
            Err(io::Error::other(message))
        }
    }

    fn stage<T>(name: &'static str, action: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        eprintln!("stage: {name}");
        action().inspect_err(|error| {
            eprintln!("stage failed: {name}, OS code: {:?}", error.raw_os_error());
        })
    }

    fn change_fake_acl(path: &Path, grant: bool) -> io::Result<()> {
        // Test-only system command on a freshly created synthetic fixture.
        let mut command = Command::new("icacls.exe");
        command.arg(path);
        if grant {
            command.args(["/grant", "*S-1-1-0:R"]);
        } else {
            command.args(["/remove:g", "*S-1-1-0"]);
        }
        ensure(
            command.output()?.status.success(),
            "synthetic ACL setup/restore failed",
        )
    }

    fn create_fake_junction(path: &Path, target: &Path) -> io::Result<()> {
        // Fixed test command; input passed as data in environment, not as script text.
        let output = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command",
                "$ErrorActionPreference='Stop'; New-Item -ItemType Junction -Path $env:BC_TEST_LINK -Target $env:BC_TEST_TARGET | Out-Null"])
            .env("BC_TEST_LINK", path)
            .env("BC_TEST_TARGET", target)
            .output()?;
        ensure(output.status.success(), "synthetic junction setup failed")
    }

    // Synthetic probe, not a shipped Node dependency. No actual key/secret is read.
    let temporary = stage("create synthetic temp root", tempfile::tempdir)?;
    let parent = stage("canonicalize synthetic temp root", || {
        temporary.path().canonicalize()
    })?;
    let storage = stage("open and pin storage root", || {
        PrivateStorageDirectory::open(&parent.join("probe-root"), true)
    })?;
    stage("recheck pinned storage root", || storage.verify())?;
    let folder = storage.path().join("credentials");
    stage("create protected credential child", || {
        create_or_validate_owner_only_directory(&folder)
    })?;
    // Keep ancestors and this final non-reparse directory pinned until the
    // credential handles are dropped. No plain path query is used in isolation.
    let dir = stage("pin credential child", || {
        OpenOptions::new()
            .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&folder)
    })?;
    let metadata = stage("read pinned child attributes", || dir.metadata())?;
    ensure(
        metadata.is_dir() && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        "invalid credential directory",
    )?;
    stage("validate child protected ACL", || {
        validate_owner_only_directory(&folder)
    })?;
    ensure(
        file_owner_sid(storage.path())? == file_owner_sid(&folder)?,
        "owner differs from verified parent",
    )?;

    println!("pass: protected directory anchored to process owner");
    let original = folder.join("synthetic.dat");
    let next = folder.join("synthetic.next");
    let mut file = stage("new synthetic credential", || {
        create_owner_only_credential_file(&original)
    })?;
    file.write_all(b"synthetic-first")?;
    file.sync_all()?;
    drop(file);
    ensure(
        create_owner_only_credential_file(&original).is_err(),
        "create_new replaced existing bytes",
    )?;
    let mut reader = stage("open synthetic credential", || {
        open_owner_only_credential_file(&original)
    })?;
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes)?;
    ensure(bytes == b"synthetic-first", "first bytes mismatch")?;
    ensure(
        OpenOptions::new().write(true).open(&original).is_err(),
        "live read handle permits write",
    )?;
    ensure(
        fs::rename(&original, folder.join("unexpected.dat")).is_err(),
        "live read handle permits rename",
    )?;
    drop(reader);
    println!("pass: create-new and same-handle read with write/rename exclusion");
    let mut file = stage("create synthetic replacement", || {
        create_owner_only_credential_file(&next)
    })?;
    file.write_all(b"synthetic-second")?;
    file.sync_all()?;
    drop(file);
    stage("atomic fake replacement", || {
        replace_owner_only_file_write_through(&next, &original)
    })?;
    let mut reader = stage("open synthetic credential", || {
        open_owner_only_credential_file(&original)
    })?;
    bytes.clear();
    reader.read_to_end(&mut bytes)?;
    ensure(bytes == b"synthetic-second", "atomic replacement mismatch")?;
    drop(reader);
    println!("pass: atomic replacement and readback");
    // Explicit negative controls: broad ACL rejected before any fake bytes read;
    // restore the synthetic file before asserting the rejection.
    change_fake_acl(&original, true)?;
    let broad_rejected = open_owner_only_credential_file(&original).is_err();
    change_fake_acl(&original, false)?;
    ensure(broad_rejected, "Everyone-readable file accepted")?;
    drop(open_owner_only_credential_file(&original)?);
    println!("pass: broad synthetic ACL rejected and restored");

    let hardlink = folder.join("synthetic-hardlink.dat");
    fs::hard_link(&original, &hardlink)?;
    let hardlink_rejected = open_owner_only_credential_file(&original).is_err()
        && open_owner_only_credential_file(&hardlink).is_err();
    fs::remove_file(&hardlink)?;
    ensure(hardlink_rejected, "hardlinked credential accepted")?;
    drop(open_owner_only_credential_file(&original)?);
    println!("pass: hardlink rejected");

    ensure(
        fs::rename(&folder, storage.path().join("unexpected-folder")).is_err(),
        "pinned directory permits rename",
    )?;
    ensure(
        fs::rename(storage.path(), parent.join("unexpected-root")).is_err(),
        "pinned storage root permits rename",
    )?;
    println!("pass: pinned root and directory reject rename");
    let fake_target = storage.path().join("fake-target");
    fs::create_dir(&fake_target)?;
    fs::create_dir(fake_target.join("nested"))?;
    let alias = storage.path().join("fake-junction");
    create_fake_junction(&alias, &fake_target)?;
    let final_rejected = PrivateStorageDirectory::open(&alias, false).is_err();
    let ancestor_rejected = PrivateStorageDirectory::open(&alias.join("nested"), false).is_err();
    fs::remove_dir(&alias)?;
    ensure(final_rejected && ancestor_rejected, "junction accepted")?;
    ensure(
        fake_target.join("nested").is_dir(),
        "junction cleanup touched target",
    )?;
    println!("pass: final and ancestor junction rejected");

    stage("recheck pinned storage root", || storage.verify())?;
    drop(dir);
    drop(storage);
    temporary.close()?;
    println!(
        "synthetic credential contract passed; product integration and physical host still unverified"
    );
    Ok(())
}

#[cfg(not(windows))]
fn main() {
    eprintln!("Windows-only synthetic contract; no native calls on this host");
}
